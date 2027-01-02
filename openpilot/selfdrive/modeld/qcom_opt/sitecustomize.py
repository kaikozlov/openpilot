import math
import os
import re
from typing import Any, cast

if os.environ.get("OPENPILOT_QCOM_OPT") == "1":
  import tinygrad.codegen.late.coalesce as coal
  import tinygrad.codegen.opt.heuristic as heur
  import tinygrad.runtime.ops_qcom as ops_qcom
  import tinygrad.runtime.support.compiler_qcom as compiler_qcom
  from tinygrad.codegen.opt import KernelOptError, Opt, OptOps
  from tinygrad.codegen.opt.postrange import Scheduler
  from tinygrad.codegen.simplify import pm_flatten_range
  from tinygrad.dtype import Invalid, dtypes
  from tinygrad.helpers import FLOAT16, IMAGE, prod, resolve_pool_pads, round_up
  from tinygrad.renderer.nir import IR3Renderer
  from tinygrad.tensor import Tensor
  from tinygrad.uop.ops import AxisType, GroupOp, Ops, PatternMatcher, UOp, UPat

  from a6xx_gemm import A6XX_T128_MERG_MAGIC, WIDE_OUT, compile_ir3_gemm, row_wave_tile, try_compile_a6xx_gemm

  _orig_heur = heur.hand_coded_optimizations

  def _strip_locals(k: Scheduler, res: Scheduler) -> Scheduler:
    kt = k.copy()
    for opt in res.applied_opts:
      if opt.op is OptOps.SPLIT and isinstance(opt.arg, tuple) and opt.arg[1] is AxisType.LOCAL:
        continue
      kt.apply_opt(opt)
    return kt

  def _const_gaxes(kt: Scheduler) -> list[int]:
    return [a for a in kt.axes_of(AxisType.GLOBAL, AxisType.WEAK, reduce=False) if kt.rngs[a].src[0].op is Ops.CONST]

  def _unwrap_index(u: UOp) -> UOp | None:
    while True:
      if u.op in (Ops.CAST, Ops.LOAD, Ops.BITCAST):
        u = u.src[0]
      elif u.op is Ops.WHERE and len(u.src) == 3:
        if u.src[2].op is Ops.CONST and u.src[2].val == 0:
          u = u.src[1]
        elif u.src[1].op is Ops.CONST and u.src[1].val == 0:
          u = u.src[2]
        else:
          return None
      else:
        break
    return u if u.op is Ops.INDEX else None

  def _split_into_factors(target: int, szs: list[int]) -> list[int] | None:
    """Factor `target` greedily across `szs` (innermost first), returning per-axis local factors."""
    from math import gcd

    rem = target
    out = [1] * len(szs)
    for i in range(len(szs) - 1, -1, -1):
      g = gcd(rem, szs[i])
      if g > 1:
        out[i] = g
        rem //= g
    return out if rem == 1 else None

  def _pick_gemm_locals(
    m_szs: list[int],
    n_szs: list[int],
    cand_pairs: list[tuple[int, int]],
    single_n_dim: bool = False,
    single_m_dim: bool = False,
  ) -> tuple[list[int], list[int]] | None:
    """Pick per-axis local splits for M axes (`m_szs`, innermost last) and N axes (`n_szs`, innermost last)
    matching the first feasible `(ln, lm)` in `cand_pairs` whose packed lidx bit width fits in 8 bits
    (max 3 local dims total, never splitting batch axes into LOCAL)."""
    for ln, lm in cand_pairs:
      if single_n_dim:
        if n_szs[-1] % ln != 0:
          continue
        n_fac = [1] * (len(n_szs) - 1) + [ln]
      else:
        n_fac = _split_into_factors(ln, n_szs)
        if n_fac is None:
          continue
      if single_m_dim:
        if m_szs[-1] % lm != 0:
          continue
        m_fac = [1] * (len(m_szs) - 1) + [lm]
      else:
        m_fac = _split_into_factors(lm, m_szs)
        if m_fac is None:
          continue
      all_l = [f for f in n_fac + m_fac if f > 1]
      if len(all_l) > 3:
        continue
      if sum((f - 1).bit_length() for f in all_l) > 8:
        continue
      return m_fac, n_fac
    return None

  def _inner_div_factor(rng: UOp, idx_uop: UOp) -> int | None:
    """If every occurrence of `rng` inside `idx_uop` is directly under `DIV(rng, const_D)` or `SHR(rng, const_S)`
    (same D >= 4), return D (meaning the inner D values of `rng` do not affect this index, e.g. merged `head*N4`)."""
    divs: set[int] = set()
    for u in idx_uop.toposort():
      if rng in u.src:
        if u.op in (Ops.DIV, Ops.TRUNCDIV) and u.src[0] is rng and u.src[1].op is Ops.CONST and isinstance(u.src[1].val, int):
          divs.add(int(u.src[1].val))
        elif u.op is Ops.SHR and u.src[0] is rng and u.src[1].op is Ops.CONST and isinstance(u.src[1].val, int):
          divs.add(1 << int(u.src[1].val))
        else:
          return None
    if len(divs) == 1:
      d = next(iter(divs))
      if d >= 4 and d % 2 == 0:
        return d
    return None

  # only for IR3's hand-written kernels. one that is tiled for wave constants, but whose images turn out not to allow them, is tiled again without
  wave_tiling = {"allowed": False, "chosen": False}

  def _try_row_tile(k: Scheduler) -> Scheduler | None:
    """16 or 12 rows by 4 columns per thread, for a multiply that _image_conv2d has stored for it (see ROWS IN CONSTANTS in a6xx_gemm)."""
    if not wave_tiling["allowed"] or not hasattr(ops_qcom, "CPRenderer") or k.reduceop is None or k.reduceop.arg[0] is not Ops.ADD:
      return None
    mul, reduces = k.reduceop.src[0], k.axes_of(AxisType.WEAK, reduce=True)
    if mul.op is not Ops.MUL or [k.full_shape[a] for a in reduces[1:]] != [2, 2]:
      return None
    factors = [_unwrap_index(x) for x in mul.src]
    if None in factors or any(cast(UOp, f).src[0].dtype != dtypes.half for f in factors):
      return None
    idxs = [cast(UOp, f).src[1].get_idx() for f in factors]
    # B's lanes are four of the output's columns, A's are steps of k
    lanes = [next((r for r in idx.split_uop(Ops.ADD) if r.op is Ops.RANGE and r.vmax == 3 and r not in k.reduceop.src), None) for idx in idxs]
    if (lanes[0] is None) == (lanes[1] is None):
      return None
    b = 0 if lanes[1] is None else 1
    of_a, of_b = idxs[1 - b].backward_slice, idxs[b].backward_slice
    outs = [k.rngs[a] for a in _const_gaxes(k)]
    # a thread's rows are next to each other in A
    in_a = [(r, u) for r in outs if r in of_a and r not in of_b for u in (12, 16) if (r.vmax + 1) % u == 0]
    terms = [*idxs[1 - b].split_uop(Ops.ADD)]
    rows, u_m = next(((r, u) for r, u in in_a if (r % u * 4).simplify() in terms), (None, 0))
    cols = [r for r in outs if r in of_b and r not in of_a and r is not lanes[b]]
    sizes = [int(r.vmax) + 1 for r in cols]
    split = next((f for t in (128, 96) if (f := _split_into_factors(t, sizes)) is not None), None)
    if rows is None or split is None or len([f for f in split if f > 1]) > 3:
      return None
    kt = k.copy()
    try:
      for r, n in ((lanes[b], 4), (rows, u_m), *((k.rngs[a], 2) for a in reduces[1:])):
        kt.apply_opt(Opt(OptOps.SPLIT, kt.rngs.index(r), (n, AxisType.UPCAST)))
      for r, f in reversed(list(zip(cols, split, strict=True))):
        if f > 1:
          kt.apply_opt(Opt(OptOps.SPLIT, kt.rngs.index(r), (f, AxisType.LOCAL)))
    except KernelOptError:
      return None
    wave_tiling["chosen"] = True
    return kt

  def _try_a6xx_gemm_tile(k: Scheduler) -> Scheduler | None:
    """Detect outer-product 2D image2d_t GEMM / 1x1-Conv / Attn@V kernels and tile for A6xx T128+MERGEDREGS."""
    if os.environ.get("OPENPILOT_A6XX_GEMM", "1") == "0" or not IMAGE:
      return None
    if k.reduceop is None or k.reduceop.arg[0] is not Ops.ADD:
      return None
    if (rows := _try_row_tile(k)) is not None:
      return rows
    # All buffers must be valid 2D images (no __global pointer args)
    if not all(coal.image_valid_dims(b.src[0].dtype, b.src[0].max_numel(), k.ren.target.arch) for b in k.bufs):
      return None

    # Identify A and B operands of the reduce MUL BEFORE applying IMAGE float4 upcasts,
    # so transposed epilogue/residual buffers (e.g. FastViT fc2's (C,H,W) residual) don't upcast M!
    red_in0 = k.reduceop.src[0]
    while red_in0.op is Ops.CAST:
      red_in0 = red_in0.src[0]
    if red_in0.op is not Ops.MUL:
      return None
    i0_pre, i1_pre = _unwrap_index(red_in0.src[0]), _unwrap_index(red_in0.src[1])
    if i0_pre is None or i1_pre is None:
      return None
    core_bufs = {k.bufs[0].src[0], i0_pre.src[0], i1_pre.src[0]}

    # Apply standard IMAGE float4 upcasts: only skip non-core transposed residuals when K4 will be >= 64
    # (for K4 < 64, 4-read transposed epilogue gather overhead outweighs GEMM savings!).
    kt = k.copy()
    for bi, buf in enumerate(kt.bufs):
      if buf.src[0] not in core_bufs:
        continue
      idx = kt.bufs[bi].src[1]
      u4 = [
        kt.rngs.index(c)
        for c in idx.get_idx().split_uop(Ops.ADD)
        if c.op is Ops.RANGE and (c.vmax + 1) % 4 == 0 and c not in idx.get_valid().backward_slice
      ]
      if u4 and (ax := u4[0]) in kt.upcastable_dims(reduce=None):
        try:
          kt.apply_opt(Opt(OptOps.SPLIT, ax, (4, AxisType.UPCAST)))
        except KernelOptError:
          return None

    # Must have 1..3 remaining reduce axes (16 <= K4_tot <= 1024), 1 reduce upcast (size 4), and 1 output upcast (size 4)
    rdims = kt.axes_of(AxisType.WEAK, reduce=True)
    rup = kt.axes_of(AxisType.UPCAST, reduce=True)
    oup = kt.axes_of(AxisType.UPCAST, reduce=False)
    if not (1 <= len(rdims) <= 3) or len(rup) != 1 or len(oup) != 1:
      return None
    if int(kt.full_shape[rup[0]]) != 4 or int(kt.full_shape[oup[0]]) != 4:
      return None
    k4 = prod(int(kt.full_shape[r]) for r in rdims)
    if not (16 <= k4 <= 1024):
      return None

    # Identify A and B operands of the reduce MUL
    red_in = kt.reduceop.src[0]
    while red_in.op is Ops.CAST:
      red_in = red_in.src[0]
    if red_in.op is not Ops.MUL:
      return None
    idx0, idx1 = _unwrap_index(red_in.src[0]), _unwrap_index(red_in.src[1])
    if idx0 is None or idx1 is None:
      return None

    # Reject gated/masked 1-loop GEMMs (multi-loop padded 3x3 convs fold image bounds into CLK_ADDRESS_CLAMP)
    if len(rdims) == 1:
      if any(r in idx0.src[1].get_valid().backward_slice for r in kt.rngs):
        return None
      if any(r in idx1.src[1].get_valid().backward_slice for r in kt.rngs):
        return None

    r_rngs = [kt.rngs[r] for r in rdims]
    k_up_rng = kt.rngs[rup[0]]
    n_up_rng = kt.rngs[oup[0]]
    a_idx_uop, b_idx_uop = idx0.src[1].get_idx(), idx1.src[1].get_idx()
    s0, s1 = a_idx_uop.backward_slice, b_idx_uop.backward_slice

    # Outer product: A has (all r_rngs, k_up_rng) and NOT n_up_rng; B has (all r_rngs, k_up_rng, n_up_rng)
    if not all(rr in s0 and rr in s1 for rr in r_rngs) or k_up_rng not in s0 or k_up_rng not in s1:
      return None
    if n_up_rng in s1 and n_up_rng not in s0:
      a_slice, b_slice = s0, s1
    elif n_up_rng in s0 and n_up_rng not in s1:
      a_idx_uop, b_idx_uop = b_idx_uop, a_idx_uop
      a_slice, b_slice = s1, s0
    else:
      return None

    ga = _const_gaxes(kt)
    m_cands = [a for a in ga if kt.rngs[a] in a_slice and kt.rngs[a] not in b_slice]
    n_cands = [a for a in ga if kt.rngs[a] in b_slice and kt.rngs[a] not in a_slice]

    # Handle merged (batch * N4) axes like Attn@V where A only uses `g // D` while B uses `g`
    n_cap: int | None = None
    if not n_cands:
      for a in reversed(ga):
        if kt.rngs[a] in b_slice and kt.rngs[a] in a_slice:
          d = _inner_div_factor(kt.rngs[a], a_idx_uop)
          if d is not None and int(kt.full_shape[a]) % d == 0:
            n_cands = [a]
            n_cap = d
            break

    if not m_cands or not n_cands:
      return None

    # Pick innermost N axis divisible by 2 (for 8-wide output tile = 2 * float4)
    n_ax = next((a for a in reversed(n_cands) if int(kt.full_shape[a]) % 2 == 0), None)
    if n_ax is None:
      return None

    # Pick innermost M axis divisible by 8 (or 4, or 3 for non-4-aligned spatial convs like 15/45 in DM)
    m_ax = next((a for a in reversed(m_cands) if int(kt.full_shape[a]) % 8 == 0), None)
    if m_ax is None:
      m_ax = next((a for a in reversed(m_cands) if int(kt.full_shape[a]) % 4 == 0), None)
    if m_ax is None:
      m_ax = next((a for a in reversed(m_cands) if int(kt.full_shape[a]) % 3 == 0), None)
    if m_ax is None:
      return None

    batch_axes = [a for a in ga if a not in m_cands and a not in n_cands]
    batch_tot = prod(int(kt.full_shape[a]) for a in batch_axes) if batch_axes else 1
    if n_cap is not None:
      batch_tot *= int(kt.full_shape[n_ax]) // n_cap

    # Put m_ax last in m_axes and n_ax last in n_axes (innermost first for local splitting)
    m_axes = [a for a in m_cands if a != m_ax] + [m_ax]
    n_axes = [a for a in n_cands if a != n_ax] + [n_ax]
    m_sz = int(kt.full_shape[m_ax])
    n4 = n_cap if n_cap is not None else int(kt.full_shape[n_ax])

    # Balanced 2D local tile preference (verified on Adreno 630 silicon):
    #   - NEVER use l_n >= 64 (L1 texture thrashing) and avoid (32, 4) when (16, 6)/(8, 12)/4x8(16, 8) fit
    #   - Prefer (8, 9) (72t = 1 wave/WG) before (16, 9) (144t = 2 waves with 16-lane tail!)
    #   - Require >= 6 waves for 8x8 (>=3 waves/SP) and >= 8 waves for 4x8 / 3x8 / 4x4 (>=4 waves/SP)!
    balanced_2d = [
      (16, 8), (8, 16), (4, 32),
      (16, 13), (8, 13), (8, 9), (16, 9),
      (16, 6), (16, 12), (8, 12), (4, 26),
      (8, 15), (4, 30), (4, 24), (4, 20), (4, 15),
      (6, 15), (12, 5),
    ]
    fallback_2d = [(32, 4)]

    def _try_wave_const() -> tuple[int, int, list[int], list[int], int] | None:
      """One row by 32 columns per thread, where the 128 rows of a wave share B's columns (see WAVE CONSTANTS in a6xx_gemm)."""
      if not wave_tiling["allowed"] or not hasattr(ops_qcom, "CPRenderer") or os.environ.get("OPENPILOT_A6XX_WAVE_CONST", "1") == "0":
        return None
      if len(rdims) != 1 or k4 % 8 or n_cap is not None or n4 % 8 or not all(i.src[0].dtype == dtypes.half for i in (idx0, idx1)):
        return None
      m_fac = _split_into_factors(128, [int(kt.full_shape[a]) for a in m_axes])
      if m_fac is None or len([f for f in m_fac if f > 1]) > 3:
        return None
      wave_tiling["chosen"] = True
      return 1, 8, m_fac, [1] * len(n_axes), 1

    force_um = int(os.environ.get("OPENPILOT_A6XX_FORCE_UM", "0"))
    chosen: tuple[int, int, list[int], list[int], int] | None = None

    def _try_tile(
      u_m: int, u_n_vec: int, min_waves: int, cands: list[tuple[int, int]], single_n: bool = True
    ) -> tuple[int, int, list[int], list[int], int] | None:
      if m_sz % u_m != 0 or n4 % u_n_vec != 0:
        return None
      m_szs = [int(kt.full_shape[a]) for a in m_axes[:-1]] + [m_sz // u_m]
      n_szs = [int(kt.full_shape[a]) for a in n_axes[:-1]] + [n4 // u_n_vec]
      picked = _pick_gemm_locals(m_szs, n_szs, cands, single_n_dim=single_n, single_m_dim=len(rdims) >= 2)
      if picked is None:
        return None
      m_fac, n_fac = picked
      wg = prod(m_fac) * prod(n_fac)
      total_tiles = batch_tot * prod(m_szs) * prod(n_szs)
      num_wgs = total_tiles // wg
      waves_per_wg = (wg + 127) // 128
      if num_wgs * waves_per_wg < min_waves:
        return None
      return u_m, u_n_vec, m_fac, n_fac, 1

    def _try_splitk_4x8() -> tuple[int, int, list[int], list[int], int] | None:
      """Split-K 4x8 for small-M GEMMs (e.g. 32x512xK, 36x256xK) that would otherwise fall back to 4x4."""
      if len(rdims) != 1 or k4 < 64 or m_sz % 4 != 0 or n4 % 2 != 0:
        return None
      m_szs = [int(kt.full_shape[a]) for a in m_axes[:-1]] + [m_sz // 4]
      n_szs = [int(kt.full_shape[a]) for a in n_axes[:-1]] + [n4 // 2]
      for ln, lm, gk in ((8, 8, 2), (4, 9, 3), (4, 9, 2), (4, 8, 4), (4, 8, 2), (8, 9, 2), (8, 6, 2), (4, 12, 2), (4, 2, 8)):
        if k4 % gk != 0 or k4 // gk < 16 or ln * lm * gk > 128:
          continue
        if (gk - 1) * ln * lm * 64 > 8192:
          continue
        if n_szs[-1] % ln != 0:
          continue
        m_fac = _split_into_factors(lm, m_szs)
        if m_fac is None:
          continue
        n_fac = [1] * (len(n_szs) - 1) + [ln]
        all_l = [f for f in n_fac + m_fac if f > 1] + [gk]
        if len(all_l) > 3 or sum((f - 1).bit_length() for f in all_l) > 8:
          continue
        num_wgs = (batch_tot * prod(m_szs) * prod(n_szs)) // (ln * lm)
        if num_wgs >= 8:
          return 4, 2, m_fac, n_fac, gk
      return None

    if force_um == 8:
      chosen = _try_tile(8, 2, 1, balanced_2d + fallback_2d, True) or _try_tile(8, 2, 1, balanced_2d + fallback_2d, False)
    elif force_um == 4:
      chosen = _try_tile(4, 2, 1, balanced_2d, True) or _try_tile(4, 2, 1, balanced_2d, False)
    elif force_um == 3:
      chosen = _try_tile(3, 2, 1, balanced_2d, True) or _try_tile(3, 2, 1, balanced_2d, False)
    elif force_um == 44:
      chosen = _try_tile(4, 1, 1, balanced_2d, True) or _try_tile(4, 1, 1, balanced_2d, False)
    else:
      min_w8 = 8 if k4 <= 16 else 6
      chosen8 = _try_tile(8, 2, min_w8, balanced_2d, True) or _try_tile(8, 2, min_w8, balanced_2d, False)
      # Silicon-verified on Adreno 630 (104x1024x512): when 8x8 has wg > 128 and <=4 WGs with large K4>=192,
      # 4x8 (8,13) (104t, 16 WGs, 4 waves/SP + SWP) beats 8x8 (16,13) (208t, 4 WGs, no SWP) by ~9%!
      if chosen8 is not None and k4 >= 192:
        wg8 = prod(chosen8[2]) * prod(chosen8[3])
        tot8 = batch_tot * prod([int(kt.full_shape[a]) for a in m_axes[:-1]] + [m_sz // 8]) * prod(
          [int(kt.full_shape[a]) for a in n_axes[:-1]] + [n4 // 2]
        )
        if wg8 > 128 and tot8 // wg8 <= 4:
          c4_1w = _try_tile(4, 2, 8, [p for p in balanced_2d if p[0] * p[1] <= 128], True)
          if c4_1w is not None:
            chosen8 = c4_1w
      chosen4 = _try_tile(4, 2, 8, balanced_2d, True) or _try_tile(4, 2, 8, balanced_2d, False)
      if chosen4 is not None and len(rdims) >= 2 and prod(chosen4[2]) * prod(chosen4[3]) <= 64:
        chosen4 = None
      chosen = (
        chosen8
        or chosen4
        or _try_tile(3, 2, 8, balanced_2d, True)
        or _try_tile(3, 2, 8, balanced_2d, False)
        or _try_tile(8, 2, min_w8, fallback_2d, True)
        or _try_tile(8, 2, min_w8, fallback_2d, False)
        or _try_splitk_4x8()
      )
      if chosen is None and k4 >= 48:
        chosen = _try_tile(4, 1, 8, balanced_2d, True) or _try_tile(4, 1, 8, balanced_2d, False)
      # splitting K adds up in another order, so those kernels keep their tile
      if chosen is not None and chosen[4] == 1:
        chosen = _try_wave_const() or chosen

    if chosen is None:
      return None

    u_m, u_n_vec, m_fac, n_fac, gk = chosen
    m_rngs = [kt.rngs[a] for a in m_axes]
    n_rngs = [kt.rngs[a] for a in n_axes]

    try:
      if u_n_vec > 1:
        n_rngs[-1] = kt.apply_opt(Opt(OptOps.SPLIT, kt.rngs.index(n_rngs[-1]), (u_n_vec, AxisType.UPCAST)))[0]
      if u_m > 1:
        m_rngs[-1] = kt.apply_opt(Opt(OptOps.SPLIT, kt.rngs.index(m_rngs[-1]), (u_m, AxisType.UPCAST)))[0]
      # Apply N locals first (innermost -> lidx0), then M locals (-> lidx1), then Split-K (-> lidx2)
      for rng, fac in reversed(list(zip(n_rngs, n_fac, strict=True))):
        if fac > 1:
          kt.apply_opt(Opt(OptOps.SPLIT, kt.rngs.index(rng), (fac, AxisType.LOCAL)))
      for rng, fac in reversed(list(zip(m_rngs, m_fac, strict=True))):
        if fac > 1:
          kt.apply_opt(Opt(OptOps.SPLIT, kt.rngs.index(rng), (fac, AxisType.LOCAL)))
      if gk > 1:
        r0 = kt.axes_of(AxisType.WEAK, reduce=True)[0]
        kt.apply_opt(Opt(OptOps.SPLIT, r0, (gk, AxisType.LOCAL, True)))
      return kt
    except KernelOptError:
      return None

  def _try_a6xx_gemv_tile(k: Scheduler) -> Scheduler | None:
    """Detect B=1 image2d_t GEMV kernels (1xK @ KxN) and tile K-first for A6xx T128+MERGEDREGS 1x4 dot-product."""
    if os.environ.get("OPENPILOT_A6XX_GEMM", "1") == "0" or not IMAGE:
      return None
    if k.reduceop is None or k.reduceop.arg[0] is not Ops.ADD:
      return None
    if not all(coal.image_valid_dims(b.src[0].dtype, b.src[0].max_numel(), k.ren.target.arch) for b in k.bufs):
      return None
    red_in0 = k.reduceop.src[0]
    while red_in0.op is Ops.CAST:
      red_in0 = red_in0.src[0]
    if red_in0.op is not Ops.MUL:
      return None
    i0_pre, i1_pre = _unwrap_index(red_in0.src[0]), _unwrap_index(red_in0.src[1])
    if i0_pre is None or i1_pre is None:
      return None
    core_bufs = {k.bufs[0].src[0], i0_pre.src[0], i1_pre.src[0]}

    kt = k.copy()
    for bi, buf in enumerate(kt.bufs):
      if buf.src[0] not in core_bufs:
        continue
      idx = kt.bufs[bi].src[1]
      u4 = [
        kt.rngs.index(c)
        for c in idx.get_idx().split_uop(Ops.ADD)
        if c.op is Ops.RANGE and (c.vmax + 1) % 4 == 0 and c not in idx.get_valid().backward_slice
      ]
      if u4 and (ax := u4[0]) in kt.upcastable_dims(reduce=None):
        try:
          kt.apply_opt(Opt(OptOps.SPLIT, ax, (4, AxisType.UPCAST)))
        except KernelOptError:
          return None

    rdims = kt.axes_of(AxisType.WEAK, reduce=True)
    rup = kt.axes_of(AxisType.UPCAST, reduce=True)
    oup = kt.axes_of(AxisType.UPCAST, reduce=False)
    ga = _const_gaxes(kt)
    if len(rdims) != 1 or len(rup) != 1 or len(oup) != 1 or len(ga) not in (1, 2):
      return None
    if int(kt.full_shape[rup[0]]) != 4 or int(kt.full_shape[oup[0]]) != 4:
      return None

    red_in = kt.reduceop.src[0]
    while red_in.op is Ops.CAST:
      red_in = red_in.src[0]
    if red_in.op is not Ops.MUL:
      return None
    idx0, idx1 = _unwrap_index(red_in.src[0]), _unwrap_index(red_in.src[1])
    if idx0 is None or idx1 is None:
      return None
    if any(r in idx0.src[1].get_valid().backward_slice for r in kt.rngs) or any(
      r in idx1.src[1].get_valid().backward_slice for r in kt.rngs
    ):
      return None
    s0, s1 = idx0.src[1].get_idx().backward_slice, idx1.src[1].get_idx().backward_slice
    rax = rdims[0]
    r_rng, k_up, o_up = kt.rngs[rax], kt.rngs[rup[0]], kt.rngs[oup[0]]
    if not (r_rng in s0 and r_rng in s1 and k_up in s0 and k_up in s1):
      return None
    if (o_up in s0) == (o_up in s1):
      return None
    b_slice, a_slice = (s0, s1) if o_up in s0 else (s1, s0)
    if len(ga) == 1:
      oax = ga[0]
    else:
      # Also allow tiny M=2 GEMVs (e.g. 2x512 @ 512x512): M axis stays global (only in A), N4 axis tiled with K-coalesced 1x4
      n_cands = [a for a in ga if kt.rngs[a] in b_slice and kt.rngs[a] not in a_slice]
      m_cands = [a for a in ga if kt.rngs[a] in a_slice and kt.rngs[a] not in b_slice]
      if len(n_cands) != 1 or len(m_cands) != 1 or int(kt.full_shape[m_cands[0]]) != 2:
        return None
      oax = n_cands[0]

    osz, k4 = int(kt.full_shape[oax]), int(kt.full_shape[rax])
    if osz < 64 or osz > 512 or osz % 16 != 0 or k4 < 64 or k4 % 16 != 0:
      return None
    o_rng = kt.rngs[oax]
    if not (o_rng in b_slice and o_rng not in a_slice):
      return None

    # Silicon-verified winners on Adreno 630 (cos=0.999999-1.000000):
    #   K4 >= 192 or K4 % 32 != 0: prefer gk=16 when k4//16 is even (enables 2x K-unroll); else pick an even-unroll gk in (30, 24, 20, 16)
    #   K4 == 128 (K==512):        (gk=32, ln=4) -> 77.1us vs 96us, 44.9us vs 56us (-20%)
    if k4 >= 192 or k4 % 32 != 0:
      if k4 % 16 == 0 and (k4 // 16) % 2 == 0:
        gk = 16
      else:
        gk = next((g for g in (30, 24, 20, 16) if k4 % g == 0 and (k4 // g) >= 2 and (k4 // g) % 2 == 0), 16)
    else:
      gk = 32
    ln = 4
    if k4 % gk != 0 or (k4 // gk) < 2 or osz % ln != 0:
      return None
    try:
      kt.apply_opt(Opt(OptOps.SPLIT, rax, (gk, AxisType.LOCAL, True)))
      kt.apply_opt(Opt(OptOps.SPLIT, oax, (ln, AxisType.LOCAL)))
      return kt
    except KernelOptError:
      return None

  def _two_output_axis(k: Scheduler) -> int | None:
    """The axis over the pairs of output texels that share one input texel: the input's index has 2 * axis + lane // 2."""
    if k.reduceop is None or len(k.axes_of(reduce=True)) != 2:
      return None
    for buf in k.bufs[1:]:
      terms = [t for t in buf.src[1].get_idx().split_uop(Ops.ADD) if len(t.src) == 2 and t.src[0].op is Ops.RANGE]
      by2 = [t for t in terms if t.src[1].op is Ops.CONST and t.src[1].val == 2]
      halves = [t for t in by2 if t.op in (Ops.DIV, Ops.TRUNCDIV) and t.src[0].vmax == 3]
      pairs = [t.src[0] for t in by2 if t.op is Ops.MUL and t.src[0].vmax % 2 == 1]
      if halves and pairs and (ax := k.rngs.index(pairs[0])) in k.upcastable_dims():
        return ax
    return None

  def _qcom_hand_coded_optimizations(k: Scheduler) -> Scheduler:
    if k.ren.target.device != "QCOM":
      return _orig_heur(k)

    # 0) Outer-product 2D image2d_t GEMM / 1x1-Conv / Attn@V -> A6xx THREAD128 + MERGEDREGS 8x8 or 4x8!
    gemm_kt = _try_a6xx_gemm_tile(k)
    if gemm_kt is not None:
      return gemm_kt

    # 0b) B=1 image2d_t GEMV (1xK @ KxN) -> A6xx THREAD128 + MERGEDREGS K-coalesced 1x4 dot-product!
    gemv_kt = _try_a6xx_gemv_tile(k)
    if gemv_kt is not None:
      return gemv_kt

    # 0c) Depthwise conv with two outputs per input channel (_image_conv2d): both output texels of an input texel in one thread.
    base = k.copy()
    if (ax := _two_output_axis(k)) is not None:
      base.apply_opt(Opt(OptOps.SPLIT, ax, (2, AxisType.UPCAST)))

    res = _orig_heur(base)

    # 1) B=1 GEMV (group_for_reduces): fill 128t/256t waves with N on lidx0 and groupK=8 on lidx1.
    if res.group_for_reduces:
      kt = k.copy()
      if IMAGE:
        for bi, buf in enumerate(kt.bufs):
          if coal.image_valid_dims(buf.src[0].dtype, buf.src[0].max_numel(), kt.ren.target.arch):
            idx = kt.bufs[bi].src[1]
            u4 = [kt.rngs.index(c) for c in idx.get_idx().split_uop(Ops.ADD)
                  if c.op is Ops.RANGE and (c.vmax + 1) % 4 == 0 and c not in idx.get_valid().backward_slice]
            if u4 and (ax := u4[0]) in kt.upcastable_dims(reduce=None):
              kt.apply_opt(Opt(OptOps.SPLIT, ax, (4, AxisType.UPCAST)))
      udims = kt.upcastable_dims()
      rdims = kt.axes_of(AxisType.WEAK, reduce=True)
      if len(udims) == 1 and len(rdims) >= 1:
        oax, rax = udims[0], rdims[0]
        osz, rsz = int(kt.full_shape[oax]), int(kt.full_shape[rax])
        is_gemv = any(kt.rngs[oax] not in b.src[1].get_idx().backward_slice for b in kt.bufs)
        if is_gemv and osz >= 32 and osz % 32 == 0 and rsz >= 64 and rsz % 32 == 0:
          try:
            kt.apply_opt(Opt(OptOps.SPLIT, oax, (2, AxisType.UPCAST)))
            rax = kt.axes_of(AxisType.WEAK, reduce=True)[0]
            kt.apply_opt(Opt(OptOps.SPLIT, rax, (4, AxisType.UPCAST)))
            oax = kt.upcastable_dims()[0]
            osz2 = int(kt.full_shape[oax])
            l_n = 32 if (osz2 % 32 == 0 and osz2 >= 64) else (16 if osz2 % 16 == 0 else 8)
            kt.apply_opt(Opt(OptOps.SPLIT, oax, (l_n, AxisType.LOCAL)))
            rax = kt.axes_of(AxisType.WEAK, reduce=True)[0]
            kt.apply_opt(Opt(OptOps.SPLIT, rax, (8, AxisType.LOCAL, True)))
            return kt
          except KernelOptError:
            pass
      # 1b) Row-packed & small-grid reductions (all silicon-verified on Adreno 630):
      #     - Q/K LN (r_sz==16, g_tot>=128): pack 8 rows x grp_k=8 (45.6 -> 24.3us!)
      #     - Fused conv+avgpool (len(rdims)>=2, g_tot>=64, r_sz>=64): pack 8 channels x grp_k=16 (1090 -> 473us, 2.3x!)
      #     - YUV channel mean/var (g_tot<=16, r_sz>=256): grp_k=64 (2x faster)
      #     - Hidden LN 104x512 (g_tot<=128, !=64, r_sz==128): grp_k=32 (11% faster)
      if len(udims) >= 1 and len(rdims) >= 1:
        g_tot = prod(int(kt.full_shape[a]) for a in udims)
        r_big = max(rdims, key=lambda a: int(kt.full_shape[a]))
        r_sz = int(kt.full_shape[r_big])
        pack_pair: tuple[int, int] | None = None
        if len(rdims) == 1 and r_sz == 16 and g_tot >= 128:
          pack_pair = (8, 8)
        elif len(rdims) >= 2 and g_tot >= 64 and g_tot % 8 == 0 and r_sz >= 64 and r_sz % 16 == 0:
          pack_pair = (8, 16)
        elif g_tot <= 16 and r_sz >= 256 and r_sz % 64 == 0:
          pack_pair = (1, 64)
        elif g_tot <= 128 and g_tot != 64 and r_sz == 128 and len(rdims) == 1:
          pack_pair = (1, 32)
        if pack_pair is not None:
          l_out, grp_k = pack_pair
          if r_sz % grp_k == 0:
            try:
              kt2 = _strip_locals(k, res)
              rdims2 = kt2.axes_of(AxisType.WEAK, reduce=True)
              ga2 = _const_gaxes(kt2)
              if rdims2 and ga2:
                rb2 = max(rdims2, key=lambda a: int(kt2.full_shape[a]))
                if int(kt2.full_shape[rb2]) % grp_k == 0:
                  kt2.apply_opt(Opt(OptOps.SPLIT, rb2, (grp_k, AxisType.LOCAL, True)))
                  if l_out > 1:
                    l_facs = _split_into_factors(l_out, [int(kt2.full_shape[a]) for a in ga2])
                    if l_facs is None:
                      raise KernelOptError("cannot factor l_out")
                    for a, f in reversed(list(zip(ga2, l_facs, strict=True))):
                      if f > 1:
                        kt2.apply_opt(Opt(OptOps.SPLIT, a, (f, AxisType.LOCAL)))
                  return kt2
            except KernelOptError:
              pass
      return res

    lcl = [int(res.full_shape[a]) for a in res.axes_of(AxisType.LOCAL)]

    # 2) Non-coalesced uint8->fp16 and KV-slot elementwise kernels.
    if res.reduceop is None:
      # 2a) Byte-wise uint8 queue shift (e.g. img_q (2, 4, 196608)): upcast contiguous axis by 4 (uchar4)!
      if (
        len(k.full_shape) == 3
        and all(b.src[0].dtype.itemsize == 1 for b in k.bufs)
        and int(k.full_shape[2]) >= 16384
        and int(k.full_shape[2]) % 256 == 0
      ):
        try:
          kt = k.copy()
          kt.apply_opt(Opt(OptOps.SPLIT, 2, (4, AxisType.UPCAST)))
          kt.apply_opt(Opt(OptOps.SPLIT, 2, (64, AxisType.LOCAL)))
          if int(kt.full_shape[0]) == 2:
            kt.apply_opt(Opt(OptOps.SPLIT, 0, (2, AxisType.LOCAL)))
          return kt
        except KernelOptError:
          pass
      # 2b) KV cache slot update (e.g. (64/96/8, 8, 2048)): coalesce 64 contiguous X threads/wave!
      if len(k.full_shape) == 3 and int(k.full_shape[2]) == 2048 and int(k.full_shape[1]) == 8:
        try:
          kt = k.copy()
          kt.apply_opt(Opt(OptOps.SPLIT, 2, (4, AxisType.UPCAST)))
          kt.apply_opt(Opt(OptOps.SPLIT, 1, (4, AxisType.UPCAST)))
          kt.apply_opt(Opt(OptOps.SPLIT, 2, (64, AxisType.LOCAL)))
          kt.apply_opt(Opt(OptOps.SPLIT, 1, (2, AxisType.LOCAL)))
          return kt
        except KernelOptError:
          pass
      # 2c) 2D uint8 perspective warp (e.g. dm_warp 960x1440): upcast X by 4 (uchar4 store) instead of 3!
      if (
        len(k.full_shape) == 2
        and k.bufs[0].src[0].dtype.itemsize == 1
        and lcl == [8, 16]
        and int(k.full_shape[0]) % 16 == 0
        and int(k.full_shape[1]) % 32 == 0
        and [int(res.full_shape[a]) for a in res.axes_of(AxisType.UPCAST)] == [3]
      ):
        try:
          kt = k.copy()
          kt.apply_opt(Opt(OptOps.SPLIT, 1, (4, AxisType.UPCAST)))
          kt.apply_opt(Opt(OptOps.SPLIT, 1, (8, AxisType.LOCAL)))
          kt.apply_opt(Opt(OptOps.SPLIT, 0, (16, AxisType.LOCAL)))
          return kt
        except KernelOptError:
          pass
      if lcl == [4, 30]:
        kt = _strip_locals(k, res)
        ga = _const_gaxes(kt)
        if len(ga) == 3 and int(kt.full_shape[ga[1]]) % 8 == 0 and int(kt.full_shape[ga[2]]) % 4 == 0 and int(kt.full_shape[ga[0]]) % 4 == 0:
          try:
            kt.apply_opt(Opt(OptOps.SPLIT, ga[1], (8, AxisType.LOCAL)))
            kt.apply_opt(Opt(OptOps.SPLIT, ga[2], (4, AxisType.LOCAL)))
            kt.apply_opt(Opt(OptOps.SPLIT, ga[0], (4, AxisType.LOCAL)))
            return kt
          except KernelOptError:
            pass
      elif lcl in ([8, 6, 2], [6, 2, 8]):
        kt = _strip_locals(k, res)
        ga = _const_gaxes(kt)
        if len(ga) == 3:
          big = max(ga, key=lambda a: int(kt.full_shape[a]))
          if int(kt.full_shape[big]) >= 4096 and int(kt.full_shape[big]) % 64 == 0:
            try:
              kt.apply_opt(Opt(OptOps.SPLIT, big, (64, AxisType.LOCAL)))
              return kt
            except KernelOptError:
              pass
      return res

    # 3) 3D Conv (n_red >= 4): compact 2D spatial patch for Adreno texture cache reuse.
    kt = _strip_locals(k, res)
    ga = _const_gaxes(kt)
    if len(ga) == 3 and len(kt.axes_of(reduce=True)) >= 4:
      a2, a1, a0 = ga[0], ga[1], ga[2]
      s2, s1, s0 = int(kt.full_shape[a2]), int(kt.full_shape[a1]), int(kt.full_shape[a0])
      for l0, l1, l2 in ((4, 8, 4), (8, 3, 4)):
        if s0 % l0 == 0 and s1 % l1 == 0 and s2 % l2 == 0:
          try:
            kt2 = kt.copy()
            kt2.apply_opt(Opt(OptOps.SPLIT, a0, (l0, AxisType.LOCAL)))
            kt2.apply_opt(Opt(OptOps.SPLIT, a1, (l1, AxisType.LOCAL)))
            kt2.apply_opt(Opt(OptOps.SPLIT, a2, (l2, AxisType.LOCAL)))
            return kt2
          except KernelOptError:
            pass

    # 4) Non-64-wave reductions -> higher Adreno THREAD64 wave utilization.
    wg = prod(lcl) if lcl else 1
    if wg <= 32 and len(lcl) == 1 and len(ga) == 1 and int(kt.full_shape[ga[0]]) == wg:
      rdims_s = kt.axes_of(AxisType.WEAK, reduce=True)
      if len(rdims_s) == 1 and int(kt.full_shape[rdims_s[0]]) >= 96 and int(kt.full_shape[rdims_s[0]]) % 3 == 0:
        try:
          kt.apply_opt(Opt(OptOps.SPLIT, rdims_s[0], (3, AxisType.LOCAL, True)))
          kt.apply_opt(Opt(OptOps.SPLIT, ga[0], (wg, AxisType.LOCAL)))
          return kt
        except KernelOptError:
          pass
    if wg == 32 and len(lcl) == 2 and len(ga) == 3 and int(kt.full_shape[ga[0]]) <= 16:
      rdims_s = kt.axes_of(AxisType.WEAK, reduce=True)
      if len(rdims_s) == 1 and int(kt.full_shape[rdims_s[0]]) >= 64 and int(kt.full_shape[rdims_s[0]]) % 8 == 0:
        if int(kt.full_shape[ga[1]]) * int(kt.full_shape[ga[2]]) == 32:
          try:
            kt.apply_opt(Opt(OptOps.SPLIT, rdims_s[0], (8, AxisType.LOCAL, True)))
            kt.apply_opt(Opt(OptOps.SPLIT, ga[2], (int(kt.full_shape[ga[2]]), AxisType.LOCAL)))
            kt.apply_opt(Opt(OptOps.SPLIT, ga[1], (int(kt.full_shape[ga[1]]), AxisType.LOCAL)))
            return kt
          except KernelOptError:
            pass
    if wg % 64 != 0 and len(lcl) == 2:
      if lcl == [8, 5] and len(ga) == 3 and int(kt.full_shape[ga[-1]]) % 12 == 0 and int(kt.full_shape[ga[0]]) % 5 == 0:
        try:
          kt.apply_opt(Opt(OptOps.SPLIT, ga[-1], (12, AxisType.LOCAL)))
          kt.apply_opt(Opt(OptOps.SPLIT, ga[0], (5, AxisType.LOCAL)))
          return kt
        except KernelOptError:
          pass
      if lcl[0] == 8 and lcl[1] in (13, 14):
        if len(ga) == 2:
          a0, a1 = ga[-1], ga[-2]
          s0, s1 = int(kt.full_shape[a0]), int(kt.full_shape[a1])
          a0_i = any(kt.rngs[a0] not in b.src[1].get_idx().backward_slice for b in kt.bufs)
          a1_i = any(kt.rngs[a1] not in b.src[1].get_idx().backward_slice for b in kt.bufs)
          if a0_i and a1_i and s0 % 32 == 0 and s1 % 2 == 0:
            try:
              kt.apply_opt(Opt(OptOps.SPLIT, a0, (32, AxisType.LOCAL)))
              kt.apply_opt(Opt(OptOps.SPLIT, a1, (2, AxisType.LOCAL)))
              return kt
            except KernelOptError:
              pass
        elif len(ga) == 3:
          a2, a1, a0 = ga[0], ga[1], ga[2]
          s2, s1, s0 = int(kt.full_shape[a2]), int(kt.full_shape[a1]), int(kt.full_shape[a0])
          a0_i = any(kt.rngs[a0] not in b.src[1].get_idx().backward_slice for b in kt.bufs)
          a1_i = any(kt.rngs[a1] not in b.src[1].get_idx().backward_slice for b in kt.bufs)
          a2_i = any(kt.rngs[a2] not in b.src[1].get_idx().backward_slice for b in kt.bufs)
          if a0_i and a1_i and a2_i and s0 == 16 and s1 % 2 == 0 and s2 % 2 == 0:
            try:
              kt.apply_opt(Opt(OptOps.SPLIT, a0, (16, AxisType.LOCAL)))
              kt.apply_opt(Opt(OptOps.SPLIT, a2, (2, AxisType.LOCAL)))
              kt.apply_opt(Opt(OptOps.SPLIT, a1, (2, AxisType.LOCAL)))
              return kt
            except KernelOptError:
              pass
          if a0_i and a1_i and s0 % 32 == 0 and s1 % 2 == 0 and s2 % 2 == 0:
            try:
              kt.apply_opt(Opt(OptOps.SPLIT, a0, (16, AxisType.LOCAL)))
              kt.apply_opt(Opt(OptOps.SPLIT, a1, (2, AxisType.LOCAL)))
              kt.apply_opt(Opt(OptOps.SPLIT, a2, (2, AxisType.LOCAL)))
              return kt
            except KernelOptError:
              pass
    return res

  def _fetch_ahead(k: Scheduler) -> Scheduler:
    """Splits long sums over few threads in two loops, in the same order. IR3 unrolls the inner one, and then reads all of its texels at once.

    It doesn't unroll loops of more than 32 steps, so each step would wait for memory, with too few threads to fill the time.
    """
    sizes = k.full_shape
    if not all(isinstance(x, int) for x in sizes) or prod(sizes[a] for a in k.axes_of(AxisType.GLOBAL, AxisType.LOCAL)) > 512:
      return k
    for rng in [k.rngs[a] for a in k.axes_of(reduce=True) if k.rngs[a].axis_type not in (AxisType.LOCAL, AxisType.UPCAST) and sizes[a] > 32]:
      steps = next((n for n in range(16, 1, -1) if rng.src[0].divides(n) is not None), 1)
      if steps > 1:
        inner = UOp.range(steps, next(k.opt_range), rng.axis_type, dtype=rng.dtype)
        k.ast = k.ast.substitute({rng: rng.replace(src=(rng.src[0].divides(steps),)) * steps + inner}, extra_pm=pm_flatten_range)
    return k

  def _optimizations(k: Scheduler) -> Scheduler:
    res = _qcom_hand_coded_optimizations(k)
    return _fetch_ahead(res) if isinstance(k.ren, IR3Renderer) else res

  cast(Any, heur).hand_coded_optimizations = _optimizations

  # Better layouts for some of the convs, which the matrix multiplies are too
  def _is_stored(t: Any) -> bool:
    """Whether `t` is a stored tensor in another shape or type, and so the same in every run"""
    return all(u.op in {*GroupOp.Movement, *GroupOp.Defines, Ops.CAST, Ops.CONST, Ops.STACK} for u in t.uop.toposort())

  _orig_image_conv2d = Tensor.image_conv2d

  def _image_conv2d(
    self: Any, weight: Any, bias: Any = None, groups: int = 1, stride: Any = 1, dilation: Any = 1, padding: Any = 0, dtype: Any = None
  ) -> Any:
    (bs, _, iy, ix), (cout, cin, H, W) = self.shape, weight.shape
    pads = resolve_pool_pads(padding, 2)

    # A matrix multiply comes as a 1x1 conv over a column of pixels. tinygrad aligns every row of pixels, so up to 63 of 64 texels are
    # padding, and each pixel is on a page of its own. Folding the column puts enough pixels in a row that none is needed.
    fold = 64 // math.gcd(round_up(cin, 4) // 4, 64)
    if H == W == ix == groups == 1 and 1 < fold < iy and iy % fold == 0 and not any(pads) and math.prod(self.shape) * fold >= 16384 * 4:
      folded = self.reshape(bs, cin, iy // fold, fold)
      return _image_conv2d(folded, weight, bias, groups, stride, dilation, padding, dtype).reshape(bs, cout, iy, 1)

    def pad_align(t: Any, dim: int) -> Any:
      align = 32 if prod(t.shape[:dim]) == 1 or prod(t.shape) < 16384 * 4 else 256
      return pad_to(t, dim, round_up(t.shape[dim], align // math.gcd(prod(t.shape[dim:]) // t.shape[dim], align)))

    def pad_to(t: Any, dim: int, size: int) -> Any:
      return t.pad(tuple((0, size - s) if d == dim else None for d, s in enumerate(t.shape)), value=Invalid) if size != t.shape[dim] else t

    # With few rows of A, each of B's texels is used only a few times, and then a thread's reads of B cost more than its math. For those,
    # neighbours in memory are what neighbouring threads read, and what one thread adds up together (see ROWS IN CONSTANTS).
    if FLOAT16 and H == W == groups == 1 and not any(pads) and (tile := row_wave_tile(bs, iy, ix, cin, cout)) is not None and _is_stored(weight):
      rows, k4, n4 = tile[0], cin // 4, cout // 4
      x = self.permute(0, 2, 3, 1).reshape(bs, iy * ix // rows, rows, k4, 4).permute(0, 1, 3, 2, 4)
      x = pad_to(x, 3, 16).cast(dtypes.half).contiguous().cast(dtypes.float)[:, :, :, :rows].permute(0, 1, 3, 2, 4)
      w = pad_to(weight.permute(1, 0, 2, 3).reshape(cin // 2, 2, n4, 4).permute(0, 2, 1, 3), 1, round_up(n4, 32))
      w = w.cast(dtypes.half).contiguous().cast(dtypes.float)[:, :n4].permute(0, 2, 1, 3).reshape(k4, 4, n4, 4).permute(2, 3, 0, 1)
      ret = (x.reshape(bs, iy, ix, 1, 1, k4, 4) * w.reshape(1, 1, 1, n4, 4, k4, 4)).sum((-2, -1)).reshape(bs, iy, ix, cout).permute(0, 3, 1, 2)
      return ret if bias is None else ret.add(bias.reshape(1, -1, 1, 1))

    # The second multiply of an MLP, from many channels to few, is the only one that reads its input. With a texel's neighbours being the same
    # channels of the next rows, a wave reads whole lines of memory, where otherwise each thread has lines of its own.
    k4, rows = cin // 4, bs * iy * ix
    if FLOAT16 and H == W == groups == 1 and not any(pads) and cin > cout and cin % 32 == cout % 32 == rows % 512 == 0 and rows <= 8192:
      x = pad_to(self.permute(1, 0, 2, 3).reshape(k4, 4, rows).permute(0, 2, 1), 1, rows + 64)
      x = x.cast(dtypes.half).contiguous().cast(dtypes.float)[:, :rows].permute(1, 0, 2)
      w = pad_to(weight.reshape(cout // 4, 4, k4, 4).permute(0, 2, 3, 1), 1, k4 + 16 * (k4 % 32 == 0))
      w = w.cast(dtypes.half).contiguous().cast(dtypes.float)[:, :k4].permute(0, 3, 1, 2)
      ret = (x.reshape(rows, 1, 1, k4, 4) * w.reshape(1, cout // 4, 4, k4, 4)).sum((-2, -1)).reshape(bs, iy, ix, cout).permute(0, 3, 1, 2)
      return ret if bias is None else ret.add(bias.reshape(1, -1, 1, 1))

    # The rows of B that a wave reads share few sets of the L2 cache if their distance divides by a large power of two. tinygrad only
    # makes room between them if the distance is one itself. It's best if it is an odd multiple of 512 bytes, 16 steps of k.
    # A single row of A has B in another layout, which adds up in another order.
    k4 = cin // 4
    if FLOAT16 and H == W == groups == 1 < iy * ix and cin % 4 == cout % 4 == 0 and k4 % 32 == 0 and k4 & (k4 - 1) and not any(pads):
      x = pad_align(self.permute(0, 2, 3, 1), 2).cast(dtypes.half).contiguous().cast(dtypes.float)[:, :, :ix, :]
      w = pad_to(weight.reshape(cout // 4, 4, k4, 4).permute(0, 2, 3, 1), 1, k4 + 16).cast(dtypes.half).contiguous().cast(dtypes.float)[:, :k4]
      ret = (x.reshape(bs, iy, ix, 1, 1, k4, 4) * w.permute(0, 3, 1, 2).reshape(1, 1, 1, cout // 4, 4, k4, 4)).sum((-2, -1))
      ret = ret.reshape(bs, iy, ix, cout).permute(0, 3, 1, 2)
      return ret if bias is None else ret.add(bias.reshape(1, -1, 1, 1))

    if not FLOAT16 or cin != 1 or groups % 4 != 0 or cout != groups * 2 or min(pads) < 0:
      return _orig_image_conv2d(self, weight, bias, groups, stride, dilation, padding, dtype)

    # A depthwise conv with two outputs per input channel, like the 7x7s with stride 2. tinygrad pads the two up to four, so only half
    # of each weight texel is used and the weights and the output stay buffers, read one value at a time. Here the outputs are packed
    # four to a texel, as in any other depthwise conv, and a thread makes both outputs of its four input channels.
    x = pad_align(self.permute(0, 2, 3, 1), 2).cast(dtypes.half).contiguous().cast(dtypes.float)[:, :, :ix, :]
    w = pad_align(weight.reshape(cout // 4, 4, H, W).permute(0, 2, 3, 1), 1).cast(dtypes.half).contiguous().cast(dtypes.float)[:, :H, ...]
    x = x.reshape(bs, iy, ix, groups).permute(0, 3, 1, 2).pad(pads)._pool((H, W), stride, dilation)  # (bs, groups, oy, ox, H, W)
    x = x.permute(0, 2, 3, 1, 4, 5).reshape(bs, (oy := x.shape[2]), (ox := x.shape[3]), groups // 4, 2, 2, 1, H, W)
    x = x.expand(bs, oy, ox, groups // 4, 2, 2, 2, H, W).reshape(bs, oy, ox, groups // 4, 2, 4, H, W)
    w = w.permute(0, 3, 1, 2).reshape(1, 1, 1, groups // 4, 2, 4, H, W)
    ret = (x * w).sum((-2, -1)).reshape(bs, oy, ox, cout).permute(0, 3, 1, 2)
    return ret if bias is None else ret.add(bias.reshape(1, -1, 1, 1))

  cast(Any, Tensor).image_conv2d = _image_conv2d

  # Hook QCOMCompiler.compile_cached to rewrite software round-to-even -> 1-cycle hardware rint()
  # and eligible GEMM kernels to A6xx THREAD128+MERGEDREGS ISA
  _ROUND_EVEN_RE = re.compile(
    "\n".join([
      r"  float (alu\d+) = \((alu\d+)\+-0\.5f\);",
      r"  float (alu\d+) = trunc\(\1\);",
      r"  float (alu\d+) = \(\2\+0\.5f\);",
      r"  float (alu\d+) = trunc\(\4\);",
      r"  float (alu\d+) = \(trunc\(\2\)\*0\.5f\);",
      r"  float (alu\d+) = \(\(\3<\1\)\?\(\3\+1\.0f\):\3\);",
      r"  float (alu\d+) = \(\(\4<\5\)\?\(\5\+-1\.0f\):\5\);",
      r"  float (alu\d+) = \(\(\(0\.0f<\2\)==\(trunc\(\6\)==\6\)\)\?\7:\8\);",
    ])
  )

  _orig_compile_cached = compiler_qcom.QCOMCompiler.compile_cached

  def _qcom_compile_cached(self: Any, src: str) -> bytes:
    if "trunc(" in src:
      src = _ROUND_EVEN_RE.sub(lambda m: f"  float {m.group(9)} = rint({m.group(2)});", src)
    lib = _orig_compile_cached(self, src)
    if os.environ.get("OPENPILOT_A6XX_GEMM", "1") != "0":
      patched = try_compile_a6xx_gemm(src, lib)
      if patched is not None:
        return patched
    return lib

  cast(Any, compiler_qcom.QCOMCompiler).compile_cached = _qcom_compile_cached

  # With IR3, the GEMM kernels keep the same hand-scheduled ISA. Their structure is read from the OpenCL text, which tinygrad
  # renders itself, and no Qualcomm compiler is loaded. Every other kernel goes through IR3.
  import tinygrad.codegen as codegen
  from tinygrad.renderer.cstyle import OpenCLRenderer, QCOMCLRenderer
  import tinygrad.renderer.nir as nir
  from tinygrad.runtime.autogen import mesa

  # tinygrad's NIR barrier only makes the threads wait for each other. Without the memory part, mesa emits no fence for local
  # memory, and now and then a thread reads what was there before its neighbours' writes arrived.
  cast(Any, nir).nbarrier = nir.nir_instr(
    has_def=False,
    intrins={
      "EXECUTION_SCOPE": mesa.SCOPE_WORKGROUP,
      "MEMORY_SCOPE": mesa.SCOPE_WORKGROUP,
      "MEMORY_SEMANTICS": mesa.NIR_MEMORY_ACQ_REL,
      "MEMORY_MODES": mesa.nir_var_mem_shared,
    },
  )(lambda b: mesa.nir_intrinsic_instr_create(b.shader, mesa.nir_intrinsic_barrier))

  # tinygrad adds up a buffer's addresses in 64 bits, which the GPU has no instructions for: a dozen per address. ldg.a and stg.a
  # add a 32-bit index, in units of the element, to the 64-bit base by themselves.
  _load_global = nir.nir_instr(
    nc=lambda n: n,
    bs=lambda u: u.dtype.bitsize,
    num_components=lambda n: n,
    intrins=lambda u: {"ACCESS": mesa.ACCESS_CAN_REORDER, "ALIGN_MUL": u.dtype.itemsize},
    srcs=lambda buf, off: [nir.nsrc(buf), nir.nsrc(off)],
  )(lambda b, buf, off, u, n: mesa.nir_intrinsic_instr_create(b.shader, mesa.nir_intrinsic_load_global_ir3))

  _store_global = nir.nir_instr(
    has_def=False,
    df=lambda buf: buf,
    num_components=lambda val: val.num_components,
    intrins=lambda itemsize: {"ALIGN_MUL": itemsize},
    srcs=lambda val, buf, off: [nir.nsrc(val), nir.nsrc(buf), nir.nsrc(off)],
  )(lambda b, buf, off, val, itemsize: mesa.nir_intrinsic_instr_create(b.shader, mesa.nir_intrinsic_store_global_ir3))

  def _is_buffer(buf: UOp) -> bool:
    return buf.op is Ops.PARAM and buf.addrspace is nir.AddrSpace.GLOBAL and not nir.is_image_shape(buf._shape)

  def _split_offset(off: UOp) -> tuple[UOp | None, int]:
    """`off` as an expression and a constant added to it"""
    const = 0
    while off.op in (Ops.CAST, Ops.ADD):
      if off.op is Ops.ADD:
        pair = next(((x, _const(c)) for x, c in (off.src, off.src[::-1]) if _const(c) is not None), None)
        if pair is None:
          break
        off, const = pair[0], const + pair[1]
      else:
        off = off.src[0]
    return off, const

  def _vectorize(uops: list[UOp]) -> dict[UOp, tuple[list[UOp], int]]:
    """Runs of four neighbouring elements that are all read, or all written, in one basic block: {access: (run, lane)}"""
    runs: dict[UOp, tuple[list[UOp], int]] = {}
    groups: dict[Any, dict[int, UOp]] = {}

    def close(which: Any = None) -> None:
      for key in [k for k in groups if which is None or which(k)]:
        lanes = groups.pop(key)
        for first in sorted(lanes):
          run = [lanes.get(first + i) for i in range(4)]
          if first % 4 == 0 and all(x is not None and x not in runs for x in run):
            runs.update({cast(UOp, x): (cast(list[UOp], run), i) for i, x in enumerate(run)})

    for u in uops:
      if u.op in (Ops.RANGE, Ops.END, Ops.BACKEDGE, Ops.IF, Ops.ENDIF, Ops.BARRIER, Ops.AFTER):
        close()
      elif u.op in (Ops.LOAD, Ops.STORE) and u.src[0].op in (Ops.INDEX, Ops.SHRINK):
        buf = u.src[0].src[0]
        if not _is_buffer(buf):
          continue
        # what's written may be read under another name, so reads and writes never move past each other
        close(lambda k, op=u.op: k[0] is not op)
        scalar = (u if u.op is Ops.LOAD else u.src[1]).max_numel() == 1
        expr, const = _split_offset(u.src[0].src[1])
        if scalar and expr is not None:
          groups.setdefault((u.op, buf, expr, u.src[2] if u.op is Ops.LOAD and len(u.src) > 2 else None), {}).setdefault(const, u)
    close()
    return runs

  _orig_drop_valid_stmts = coal._drop_valid_stmts

  def _drop_valid_stmts(valid: UOp, idx: UOp, height: int, width: int) -> list[UOp]:
    """tinygrad solves a condition for one of its terms to see whether the image's border takes care of it. Now and then, depending on the
    order it has simplified things in, another term contains that one too, and the substitution never ends. Such a condition is kept.

    The image's size is the one that drops the most conditions, and without any, the one that the first access finds easiest, which may make the
    other ones divide. So the size in which _image_conv2d has stored 2048 rows counts as if it dropped one."""
    divides = {Ops.MOD, Ops.DIV, Ops.AND, Ops.SHR}
    if valid.op is Ops.CONST and width % 2048 == 64 and height % 16 == 0 and not {u.op for u in idx.simplify().toposort()} & divides:
      return [valid]
    dropped = []
    for stmt in valid.split_uop(Ops.AND):
      try:
        dropped += _orig_drop_valid_stmts(stmt, idx, height, width)
      except RuntimeError:
        pass
    return dropped

  cast(Any, coal)._drop_valid_stmts = _drop_valid_stmts

  _orig_ir3_prerender = IR3Renderer.prerender

  def _ir3_prerender(self: Any, uops: list[UOp]) -> None:
    _orig_ir3_prerender(self, uops)
    self.runs, self.run_loads, self.run_stores = _vectorize(uops), {}, {}

  cast(Any, IR3Renderer).prerender = _ir3_prerender

  def _const(u: UOp) -> Any:
    while u.op is Ops.CAST:
      u = u.src[0]
    return u.val if u.op is Ops.CONST else None

  def _with_const(u: UOp, op: Ops, val: float) -> UOp | None:
    """`x` of `x op val`"""
    if u.op is not op or len(u.src) != 2:
      return None
    return next((x for x, c in (u.src, u.src[::-1]) if _const(c) == val), None)

  def _round_even_arg(u: UOp) -> UOp | None:
    """`x` if `u` is how tinygrad writes round(x) with trunc, the same expression that _ROUND_EVEN_RE looks for."""
    cond, up, down = u.src
    if up.op is not Ops.WHERE or down.op is not Ops.WHERE or cond.op is not Ops.CMPEQ:
      return None
    t0, t1 = up.src[2], down.src[2]
    if t0.op is not Ops.TRUNC or t1.op is not Ops.TRUNC:
      return None
    lo, hi = t0.src[0], t1.src[0]
    x = _with_const(lo, Ops.ADD, -0.5)
    if x is None or x.dtype != dtypes.float or _with_const(hi, Ops.ADD, 0.5) is not x:
      return None
    if up.src[0].op is not Ops.CMPLT or up.src[0].src != (t0, lo) or _with_const(up.src[1], Ops.ADD, 1.0) is not t0:
      return None
    if down.src[0].op is not Ops.CMPLT or down.src[0].src != (hi, t1) or _with_const(down.src[1], Ops.ADD, -1.0) is not t1:
      return None
    for pos, even in (cond.src, cond.src[::-1]):
      if pos.op is Ops.CMPLT and even.op is Ops.CMPEQ and _const(pos.src[0]) == 0 and pos.src[1] is x:
        for half_trunc, half in (even.src, even.src[::-1]):
          if half_trunc.op is Ops.TRUNC and half_trunc.src[0] is half:
            whole = _with_const(half, Ops.MUL, 0.5)
            if whole is not None and whole.op is Ops.TRUNC and whole.src[0] is x:
              return x
    return None

  def _global_index(ctx: Any, buf: UOp, off: UOp, lane: int = 0) -> Any:
    """The 32-bit index, or None for one that mesa would put in the instruction, where it assumes 32-bit elements."""
    if not _is_buffer(buf) or off.vmin == off.vmax:
      return None
    idx = nir.nalu(ctx.b, "u2u32", ctx.r[off])
    return nir.nalu(ctx.b, "iadd", idx, nir.nimm(ctx.b, -lane, dtypes.int)) if lane else idx

  def _lower_load(ctx: Any, x: UOp, buf: UOp, off: UOp, alt: UOp | None = None, gate: UOp | None = None) -> Any:
    run, lane = ctx.runs.get(x, ([x], 0))
    if run[0] not in ctx.run_loads or len(run) == 1:
      if (idx := _global_index(ctx, buf, off, lane)) is None:
        return None

      def load() -> Any:
        return _load_global(ctx.b, ctx.r[buf], idx, x, len(run) if len(run) > 1 else x.max_numel())

      if len(run) == 1:
        return load() if gate is None else nir.if_phi(ctx.b, ctx.r[gate], load, lambda: ctx.r[alt])
      if gate is None:
        ctx.run_loads[run[0]] = load()
      else:
        zero = nir.nimm(ctx.b, 0, x.dtype)
        none = nir.nalu(ctx.b, "vec4", zero, zero, zero, zero)
        ctx.run_loads[run[0]] = nir.if_phi(ctx.b, ctx.r[gate], load, lambda: none)
    val = nir.nchannel(ctx.b, ctx.run_loads[run[0]], lane)
    return val if gate is None else nir.nalu(ctx.b, "bcsel", ctx.r[gate], val, ctx.r[alt])

  def _lower_store(ctx: Any, x: UOp, buf: UOp, off: UOp, val: UOp) -> Any:
    run, lane = ctx.runs.get(x, ([x], 0))
    if (idx := _global_index(ctx, buf, off, lane)) is None:
      return None
    if len(run) == 1:
      return _store_global(ctx.b, ctx.r[buf], idx, ctx.r[val], buf.dtype.itemsize)
    # the last one of a run writes them all
    done = ctx.run_stores.setdefault(run[0], {})
    done[lane] = ctx.r[val]
    if len(done) < len(run):
      return ctx.r[buf]
    return _store_global(ctx.b, ctx.r[buf], idx, nir.nalu(ctx.b, "vec4", *(done[i] for i in range(4))), buf.dtype.itemsize)

  def _lower_where(ctx: Any, u: UOp) -> Any:
    return None if (x := _round_even_arg(u)) is None else nir.nalu(ctx.b, "fround_even", ctx.r[x])

  def _lower_mul(ctx: Any, u: UOp) -> Any:
    """A 32-bit multiply takes three instructions, one of numbers that fit in 24 bits takes one."""
    if any(x.vmin < -(1 << 23) or x.vmax >= 1 << 23 for x in u.src):
      return None
    return nir.nalu(ctx.b, "imul24", *(ctx.r[x] for x in u.src))

  _mem = UPat((Ops.INDEX, Ops.SHRINK), src=(UPat.var("buf"), UPat.var("off")), allow_any_len=True)
  cast(Any, IR3Renderer).def_rewrite = (
    PatternMatcher(
      [
        (UPat(Ops.LOAD, src=(_mem, UPat.var("alt"), UPat.var("gate")), name="x"), _lower_load),
        (UPat(Ops.LOAD, src=(_mem,), name="x"), _lower_load),
        (UPat(Ops.STORE, src=(_mem, UPat.var("val")), name="x"), _lower_store),
        (UPat(Ops.WHERE, name="u"), _lower_where),
        (UPat(Ops.MUL, dtype=dtypes.int, name="u"), _lower_mul),
      ]
    )
    + IR3Renderer.def_rewrite
  )

  class _NotAGemm(Exception):
    pass

  class _GemmCompiler:
    def __init__(self, fp16_params: frozenset[int]) -> None:
      self.fp16_params = fp16_params

    def compile_cached(self, src: str) -> bytes:
      if (lib := compile_ir3_gemm(src, self.fp16_params)) is None:
        raise _NotAGemm
      return lib

  class _GemmRenderer(QCOMCLRenderer):
    def __init__(self, target: Any, fp16_params: frozenset[int]) -> None:
      OpenCLRenderer.__init__(self, target)
      self.compiler = cast(Any, _GemmCompiler(fp16_params))

  _orig_do_to_program = codegen.do_to_program

  def _qcom_do_to_program(ast: UOp, renderer: Any) -> UOp:
    if isinstance(renderer, IR3Renderer) and ast.op is Ops.SINK and os.environ.get("OPENPILOT_A6XX_GEMM", "1") != "0":
      fp16_params = frozenset(u.arg.slot for u in ast.toposort() if u.op is Ops.PARAM and u.dtype == dtypes.half)
      for wave_const in (True, False):
        wave_tiling["allowed"], wave_tiling["chosen"] = wave_const, False
        try:
          return _orig_do_to_program(ast, _GemmRenderer(renderer.target, fp16_params))
        except _NotAGemm:
          if not wave_tiling["chosen"]:
            break
        finally:
          wave_tiling["allowed"] = False
    return _orig_do_to_program(ast, renderer)

  cast(Any, codegen).do_to_program = _qcom_do_to_program

  # Hook QCOMProgramData.__init__ so max_threads accounts for MERGEDREGS aliasing
  _orig_pd_init = ops_qcom.QCOMProgramData.__init__

  def _qcom_pd_init(self: Any, dev: str, obj: Any) -> None:
    is_t128m = isinstance(obj.lib, (bytes, bytearray)) and obj.lib.endswith(A6XX_T128_MERG_MAGIC)
    self._a6xx_t128_merg = is_t128m
    _orig_pd_init(self, dev, obj)
    # which textures an IR3 GEMM reads two RGBA16F texels at a time
    flags = int.from_bytes(obj.lib[: -len(A6XX_T128_MERG_MAGIC)][-4:], "little") if is_t128m and self.NIR else 0
    self._a6xx_wide_tex = flags & 0xFFFF
    # the argument it copies to the constant registers itself
    self._a6xx_wave_const = (flags >> 16) - 1 if flags >> 16 else None
    if is_t128m:
      eff = max(1, self.fregs, (self.hregs + 1) // 2)
      self.max_threads = min(1024, ((384 * 32) // (eff * 128)) * 128)

  cast(Any, ops_qcom.QCOMProgramData).__init__ = _qcom_pd_init

  # Hook QCOM command-buffer emission (CPRenderer in tinygrad hcq2, or QCOMComputeQueue in older tinygrad) so patched
  # binaries emit THREAD128 + MERGEDREGS and track exact per-buffer (base_uop, byte_lo, byte_hi) hazards to elide
  # redundant WFI / cache / static regs.
  _orig_cntl0 = ops_qcom.qreg.a6xx_sp_cs_cntl_0
  _orig_wge = ops_qcom.qreg.a6xx_sp_cs_wge_cntl
  _orig_tex0 = ops_qcom.qreg.a6xx_tex_const_0
  _orig_tex1 = ops_qcom.qreg.a6xx_tex_const_1
  _orig_mode = ops_qcom.qreg.a6xx_sp_mode_cntl
  _orig_cntl1 = ops_qcom.qreg.a6xx_sp_cs_cntl_1
  _orig_const = ops_qcom.qreg.a6xx_sp_cs_const_config

  def _wide_tex_regs(mask: int) -> tuple[Any, Any]:
    """Texture descriptors in qcom_kernargs' order, where those in `mask` become RGBA32_UINT at half the width."""
    n_tex, wide = 0, False

    def tex0(*a: Any, **kw: Any) -> Any:
      nonlocal n_tex, wide
      # written images have the same descriptor without a swizzle, and aren't counted
      wide = bool(mask >> n_tex & 1 if a else mask & WIDE_OUT)
      n_tex += bool(a)
      return _orig_tex0(*a, **(kw | {"fmt": ops_qcom.mesa.FMT6_32_32_32_32_UINT} if wide else kw))

    def tex1(*a: Any, **kw: Any) -> Any:
      return _orig_tex1(*a, **(kw | {"width": kw["width"] // 2} if wide else kw))

    return tex0, tex1

  _STATIC_CS_REGS = {
    ops_qcom.mesa.REG_A6XX_SP_CS_TSIZE,
    ops_qcom.mesa.REG_A6XX_SP_CS_USIZE,
    ops_qcom.mesa.REG_A6XX_SP_MODE_CNTL,
    ops_qcom.mesa.REG_A6XX_SP_PERFCTR_SHADER_MASK,
    ops_qcom.mesa.REG_A6XX_TPL1_MODE_CNTL,
    ops_qcom.mesa.REG_A6XX_TPL1_DBG_ECO_CNTL,
    ops_qcom.mesa.REG_A6XX_SP_REG_PROG_ID_0,
  }

  # Kernels that spill share the device's one private-memory stack, so two of them must never run at the same time
  _PVTMEM = (object(), 0, 1)

  def _wants_thread128(prg: Any, call: Any) -> bool:
    """Whether an IR3 kernel is a plain shuffle of one or two images, which 128 threads at a time do faster than 64.

    What calculates more, loops or branches is as fast or slower that way.
    """
    if len(prg.src) < 4 or prod(prg.arg.launch_dims(call)[1]) <= 64:
      return False
    images: set[UOp] = set()
    for u in prg.src[0].toposort():
      if u.op in (Ops.RANGE, Ops.REDUCE, Ops.IF, Ops.BUFFER):
        return False
      if u.op is Ops.LOAD:
        if len(u.src) > 1 or not ops_qcom.is_image_shape(u.src[0].src[0]._shape):
          return False
        images.add(u.src[0].src[0])
    return 1 <= len(images) <= 2

  def _dt_interval(addr_uop: Any, sig: Any) -> tuple[Any, int, int] | None:
    if addr_uop.op is not Ops.GETADDR or not addr_uop.src:
      return None
    try:
      base, off = ops_qcom.unwrap_view(addr_uop.src[0]) if hasattr(ops_qcom, "unwrap_view") else addr_uop.src[0].buffer_view
    except RuntimeError:
      return None
    _, _, dt, shape = sig
    if isinstance(off, int) and all(isinstance(d, int) for d in shape):
      if ops_qcom.is_image_shape(shape):
        sz = shape[0] * ((shape[1] * 4 * dt.itemsize + 63) & ~63)
      else:
        sz = prod(shape) * dt.itemsize
      return (base, off, off + sz)
    return (base, 0, 1 << 60)

  def _dt_overlaps(a_list: list[tuple[Any, int, int] | None], b_list: list[tuple[Any, int, int] | None]) -> bool:
    if not a_list or not b_list:
      return False
    for a in a_list:
      if a is None:
        return True
      ab, alo, ahi = a
      for b in b_list:
        if b is None:
          return True
        if ab is b[0] and alo < b[2] and b[1] < ahi:
          return True
    return False

  def _dt_rw_slots(prg: Any, n_kargs: int) -> tuple[set[int], set[int]]:
    outs = getattr(prg.arg, "outs", None)
    ins = getattr(prg.arg, "ins", None)
    if outs and ins is not None:
      return set(ins), set(outs)
    if not prg.src or prg.src[0].op is not Ops.SINK:
      all_s = set(range(n_kargs))
      return all_s, all_s
    w_slots: set[int] = set()
    r_slots: set[int] = set()
    for u in prg.src[0].toposort():
      if u.op is Ops.STORE and u.src:
        idx = _unwrap_index(u.src[0])
        if idx is not None and idx.src and idx.src[0].op is Ops.PARAM:
          pa = idx.src[0].arg
          slot = pa.slot if hasattr(pa, "slot") else pa
          if isinstance(slot, int):
            w_slots.add(slot)
      elif u.op is Ops.LOAD and u.src:
        idx = _unwrap_index(u.src[0])
        if idx is not None and idx.src and idx.src[0].op is Ops.PARAM:
          pa = idx.src[0].arg
          slot = pa.slot if hasattr(pa, "slot") else pa
          if isinstance(slot, int):
            r_slots.add(slot)
    if not w_slots:
      all_s = set(range(n_kargs))
      return all_s, all_s
    # Any slot not seen in STORE is conservatively a read
    for i in range(n_kargs):
      if i not in w_slots:
        r_slots.add(i)
    return r_slots, w_slots

  if hasattr(ops_qcom, "CPRenderer"):
    _orig_cp_select_line = ops_qcom.CPRenderer.select_line
    _orig_pkt4 = ops_qcom.pkt4
    _orig_pkt7 = ops_qcom.pkt7
    _orig_qcf = ops_qcom.qcom_cache_flush

    def _qcom_cp_select(self: Any, q: Any, lines: tuple[Any, ...]) -> list[Any]:
      ctx = self.ctx(q)
      dep_mode = int(os.environ.get("OPENPILOT_QCOM_DEP_TRACK", "1"))
      w_uav: list[tuple[Any, int, int] | None] = []
      w_glob: list[tuple[Any, int, int] | None] = []
      reads: list[tuple[Any, int, int] | None] = []
      # waited for but not flushed: a texture read can still get what its cache held before the write
      unflushed: list[tuple[Any, int, int] | None] = []
      inited_nir: bool | None = None
      border_set = False
      wave_const = False
      out: list[Any] = []

      def _reset() -> None:
        nonlocal inited_nir, border_set
        w_uav.clear()
        w_glob.clear()
        reads.clear()
        unflushed.clear()
        inited_nir = None
        border_set = False

      for u in (q, *lines):
        if u.op is Ops.CALL and u.src and u.src[0].op is Ops.PROGRAM:
          call, prg = u, u.src[0]
          is_t128m = (
            len(prg.src) > 3
            and isinstance(prg.src[3].arg, (bytes, bytearray))
            and prg.src[3].arg.endswith(A6XX_T128_MERG_MAGIC)
          )
          if not is_t128m and dep_mode == 0:
            out.extend(_orig_cp_select_line(self, u, ctx))
            continue

          r_ivs: list[tuple[Any, int, int] | None] = []
          w_ivs: list[tuple[Any, int, int] | None] = []
          w_has_glob = False
          if dep_mode > 0:
            data, _ = ops_qcom.qcom_build_program(prg, ctx)
            kargs = ops_qcom.get_call_kernel_args(call, prg, ctx)
            r_slots, w_slots = _dt_rw_slots(prg, len(kargs))
            r_ivs = [_dt_interval(kargs[i], data.signature[i]) for i in r_slots if i < len(kargs)]
            w_ivs = [_dt_interval(kargs[i], data.signature[i]) for i in w_slots if i < len(kargs)]
            w_has_glob = any(not ops_qcom.is_image_shape(data.signature[i][3]) for i in w_slots if i < len(kargs))
            if data.pvtmem:
              w_ivs.append(_PVTMEM)

            raw_uav = _dt_overlaps(r_ivs, w_uav) or _dt_overlaps(r_ivs, unflushed)
            raw_glob = _dt_overlaps(r_ivs, w_glob)
            waw_uav = _dt_overlaps(w_ivs, w_uav)
            waw_glob = _dt_overlaps(w_ivs, w_glob)
            war_any = _dt_overlaps(w_ivs, reads)

            need_init = inited_nir != data.NIR
            # Adreno 630: naked CACHE_INVALIDATE can discard dirty UCHE lines from stib; always use CACHE_FLUSH_TS + WFI
            # on true RAW / global-WAW / start-of-queue boundaries, and elide barriers entirely on independent dispatches.
            need_flush = need_init or raw_uav or raw_glob or waw_glob
            # A wave's constants are only its own if the kernel starts on an idle GPU, and the constants' mode changes with it.
            ubo = data._a6xx_wave_const
            new_mode = wave_const != (ubo is not None)
            wave_const = ubo is not None
            need_wfi = need_flush or waw_uav or war_any or wave_const or new_mode
            elide_upd = dep_mode >= 2 and not need_init

            def _filt_pkt4(
              reg: int,
              *vals: Any,
              _need_init: bool = need_init or new_mode,
              _elide_upd: bool = elide_upd,
            ) -> list[Any]:
              nonlocal border_set
              if not _need_init and reg in _STATIC_CS_REGS:
                return []
              if _elide_upd and reg == ops_qcom.mesa.REG_A6XX_SP_UPDATE_CNTL:
                return []
              if reg == ops_qcom.mesa.REG_A6XX_TPL1_CS_BORDER_COLOR_BASE:
                if border_set:
                  return []
                border_set = True
              return _orig_pkt4(reg, *vals)

            def _filt_pkt7(
              opcode: int,
              *vals: Any,
              _need_init: bool = need_init,
              _need_wfi: bool = need_wfi,
              _need_flush: bool = need_flush,
              _ubo: Any = None if ubo is None else kargs[ubo],
            ) -> list[Any]:
              if not _need_init and opcode == ops_qcom.mesa.CP_SET_MARKER:
                return []
              if opcode == ops_qcom.mesa.CP_WAIT_FOR_IDLE:
                if not _need_wfi:
                  return []
                unflushed.extend(w_uav + w_glob)
                w_uav.clear()
                w_glob.clear()
                reads.clear()
                if _need_flush:
                  unflushed.clear()
                  return _orig_qcf(ctx) + _orig_pkt7(ops_qcom.mesa.CP_WAIT_FOR_IDLE)
                return _orig_pkt7(ops_qcom.mesa.CP_WAIT_FOR_IDLE)
              if opcode == ops_qcom.mesa.CP_EXEC_CS and _ubo is not None:
                return _orig_pkt7(
                  ops_qcom.mesa.CP_LOAD_STATE6_FRAG,
                  ops_qcom.qreg.cp_load_state6_0(
                    state_type=ops_qcom.mesa.ST6_UBO, state_src=ops_qcom.mesa.SS6_DIRECT, state_block=ops_qcom.mesa.SB6_CS_SHADER, num_unit=1
                  ),
                  0,
                  0,
                  _ubo + (0x7FFF << 49),
                ) + _orig_pkt7(opcode, *vals)
              return _orig_pkt7(opcode, *vals)

            ops_qcom.pkt4 = _filt_pkt4
            ops_qcom.pkt7 = _filt_pkt7
            ops_qcom.qcom_cache_flush = lambda _devs: []
            inited_nir = data.NIR

          is_shuffle = not is_t128m and ops_qcom.qcom_build_program(prg, ctx)[0].NIR and _wants_thread128(prg, call)
          if is_t128m:
            ops_qcom.qreg.a6xx_sp_cs_cntl_0 = (
              lambda *a, **kw: _orig_cntl0(*a, **(kw | {"threadsize": ops_qcom.mesa.THREAD128}))
              | ops_qcom.mesa.A6XX_SP_CS_CNTL_0_MERGEDREGS
            )
            ops_qcom.qreg.a6xx_sp_cs_wge_cntl = lambda *a, **kw: _orig_wge(*a, **(kw | {"threadsize": ops_qcom.mesa.THREAD128}))
            if ops_qcom.qcom_build_program(prg, ctx)[0]._a6xx_wave_const is not None:
              ops_qcom.qreg.a6xx_sp_mode_cntl = lambda *a, **kw: _orig_mode(*a, **(kw | {"constant_demotion_enable": False}))
              ops_qcom.qreg.a6xx_sp_cs_cntl_1 = lambda *a, **kw: _orig_cntl1(*a, **(kw | {"constantrammode": ops_qcom.mesa.CONSTLEN_512}))
              ops_qcom.qreg.a6xx_sp_cs_const_config = lambda *a, **kw: _orig_const(*a, **(kw | {"constlen": 512 // 4}))
            if wide_tex := ops_qcom.qcom_build_program(prg, ctx)[0]._a6xx_wide_tex:
              ops_qcom.qreg.a6xx_tex_const_0, ops_qcom.qreg.a6xx_tex_const_1 = _wide_tex_regs(wide_tex)
          elif is_shuffle:
            ops_qcom.qreg.a6xx_sp_cs_cntl_0 = lambda *a, **kw: _orig_cntl0(*a, **(kw | {"threadsize": ops_qcom.mesa.THREAD128}))
            ops_qcom.qreg.a6xx_sp_cs_wge_cntl = lambda *a, **kw: _orig_wge(*a, **(kw | {"threadsize": ops_qcom.mesa.THREAD128}))
          try:
            out.extend(ops_qcom.qcom_exec(ctx, call, prg))
            if dep_mode > 0:
              if w_has_glob:
                w_glob.extend(w_ivs)
              else:
                w_uav.extend(w_ivs)
              reads.extend(r_ivs)
          finally:
            if dep_mode > 0:
              ops_qcom.pkt4 = _orig_pkt4
              ops_qcom.pkt7 = _orig_pkt7
              ops_qcom.qcom_cache_flush = _orig_qcf
            if is_t128m or is_shuffle:
              ops_qcom.qreg.a6xx_sp_cs_cntl_0 = _orig_cntl0
              ops_qcom.qreg.a6xx_sp_cs_wge_cntl = _orig_wge
              ops_qcom.qreg.a6xx_tex_const_0 = _orig_tex0
              ops_qcom.qreg.a6xx_tex_const_1 = _orig_tex1
              ops_qcom.qreg.a6xx_sp_mode_cntl = _orig_mode
              ops_qcom.qreg.a6xx_sp_cs_cntl_1 = _orig_cntl1
              ops_qcom.qreg.a6xx_sp_cs_const_config = _orig_const
        else:
          if dep_mode > 0 and u.op is not Ops.PARAM:
            is_wait_or_ts = u.op is Ops.BACKEDGE or (
              u.op is Ops.CALL and u.src and u.src[0].op is Ops.NATIVE and u.src[0].arg.code == "timestamp"
            )
            if is_wait_or_ts and (w_glob or w_uav):
              out.extend(_orig_qcf(ctx) + _orig_pkt7(ops_qcom.mesa.CP_WAIT_FOR_IDLE))
            if u.op is not Ops.BARRIER or u.arg == "system":
              _reset()
          out.extend(_orig_cp_select_line(self, u, ctx))
      return out

    cast(Any, ops_qcom.CPRenderer).select = _qcom_cp_select
  else:
    _orig_exec = ops_qcom.QCOMComputeQueue.exec
    _orig_signal = ops_qcom.QCOMComputeQueue.signal
    _orig_wait = ops_qcom.QCOMComputeQueue.wait
    _orig_timestamp = ops_qcom.QCOMComputeQueue.timestamp
    _orig_membar = ops_qcom.QCOMComputeQueue.memory_barrier

    def _dt_reset(q: Any) -> None:
      q._dt_w_uav = []
      q._dt_w_glob = []
      q._dt_reads = []
      q._dt_unflushed = []  # waited for but not flushed: a texture read can still get what its cache held before the write
      q._dt_inited_nir = None
      q._dt_border_set = False

    def _qcom_signal(self: Any, signal: Any, value: Any) -> Any:
      _dt_reset(self)
      return _orig_signal(self, signal, value)

    def _qcom_wait(self: Any, signal: Any, value: Any) -> Any:
      if getattr(self, "_dt_w_glob", None) or getattr(self, "_dt_w_uav", None):
        self._cache_flush(write_back=True, invalidate=False, sync=True, memsync=False)
      _dt_reset(self)
      return _orig_wait(self, signal, value)

    def _qcom_timestamp(self: Any, signal: Any) -> Any:
      if getattr(self, "_dt_w_glob", None) or getattr(self, "_dt_w_uav", None):
        self._cache_flush(write_back=True, invalidate=False, sync=True, memsync=False)
      _dt_reset(self)
      return _orig_timestamp(self, signal)

    def _qcom_membar(self: Any) -> Any:
      _dt_reset(self)
      return _orig_membar(self)

    def _qcom_exec(self: Any, call: Any, prg: Any) -> None:
      is_t128m = (
        len(prg.src) > 3
        and isinstance(prg.src[3].arg, (bytes, bytearray))
        and prg.src[3].arg.endswith(A6XX_T128_MERG_MAGIC)
      )
      dep_mode = int(os.environ.get("OPENPILOT_QCOM_DEP_TRACK", "1"))
      if not is_t128m and dep_mode == 0:
        return _orig_exec(self, call, prg)

      orig_cf = self._cache_flush
      orig_cmd = self.cmd
      orig_reg = self.reg

      if dep_mode > 0:
        if not hasattr(self, "_dt_w_uav"):
          _dt_reset(self)
        data, _ = ops_qcom.qcom_build_program(prg, self.devs)
        kargs = ops_qcom.get_call_kernel_args(call, prg, self.devs)
        r_slots, w_slots = _dt_rw_slots(prg, len(kargs))
        r_ivs = [_dt_interval(kargs[i], data.signature[i]) for i in r_slots if i < len(kargs)]
        w_ivs = [_dt_interval(kargs[i], data.signature[i]) for i in w_slots if i < len(kargs)]
        w_has_glob = any(not ops_qcom.is_image_shape(data.signature[i][3]) for i in w_slots if i < len(kargs))
        if data.pvtmem:
          w_ivs.append(_PVTMEM)

        raw_uav = _dt_overlaps(r_ivs, self._dt_w_uav) or _dt_overlaps(r_ivs, self._dt_unflushed)
        raw_glob = _dt_overlaps(r_ivs, self._dt_w_glob)
        waw_uav = _dt_overlaps(w_ivs, self._dt_w_uav)
        waw_glob = _dt_overlaps(w_ivs, self._dt_w_glob)
        war_any = _dt_overlaps(w_ivs, self._dt_reads)

        need_init = self._dt_inited_nir != data.NIR
        need_flush = need_init or raw_uav or raw_glob or waw_glob
        need_wfi = need_flush or waw_uav or war_any
        elide_upd = dep_mode >= 2 and not need_init

        def _filt_reg(reg: int, *vals: Any) -> Any:
          if not need_init and reg in _STATIC_CS_REGS:
            return None
          if elide_upd and reg == ops_qcom.mesa.REG_A6XX_SP_UPDATE_CNTL:
            return None
          if reg == ops_qcom.mesa.REG_A6XX_TPL1_CS_BORDER_COLOR_BASE:
            if self._dt_border_set:
              return None
            self._dt_border_set = True
          return orig_reg(reg, *vals)

        def _filt_cmd(opcode: int, *vals: Any) -> Any:
          if not need_init and opcode == ops_qcom.mesa.CP_SET_MARKER:
            return None
          if opcode == ops_qcom.mesa.CP_WAIT_FOR_IDLE:
            if not need_wfi:
              if os.environ.get("OPENPILOT_QCOM_DEP_LOG") == "1":
                self._dt_elided = getattr(self, "_dt_elided", 0) + 1
              return None
            if need_flush:
              dummy = ops_qcom.UOp.extern((0x1000,), ops_qcom.dtypes.uint8, self.devs[0], "dummy")
              orig_cmd(ops_qcom.mesa.CP_EVENT_WRITE, ops_qcom.mesa.CACHE_FLUSH_TS, dummy.getaddr(self.devs), 0)
              orig_cmd(ops_qcom.mesa.CP_WAIT_FOR_IDLE)
              self._dt_unflushed.clear()
            else:
              orig_cmd(ops_qcom.mesa.CP_WAIT_FOR_IDLE)
              self._dt_unflushed.extend(self._dt_w_uav + self._dt_w_glob)
            self._dt_w_uav.clear()
            self._dt_w_glob.clear()
            self._dt_reads.clear()
            return None
          return orig_cmd(opcode, *vals)

        if os.environ.get("OPENPILOT_QCOM_DEP_LOG") == "1":
          self._dt_total = getattr(self, "_dt_total", 0) + 1

        self.reg = _filt_reg
        self.cmd = _filt_cmd
        self._cache_flush = lambda *a, **kw: None
        self._dt_inited_nir = data.NIR
      if is_t128m:
        ops_qcom.qreg.a6xx_sp_cs_cntl_0 = (
          lambda *a, **kw: _orig_cntl0(*a, **(kw | {"threadsize": ops_qcom.mesa.THREAD128}))
          | ops_qcom.mesa.A6XX_SP_CS_CNTL_0_MERGEDREGS
        )
        ops_qcom.qreg.a6xx_sp_cs_wge_cntl = lambda *a, **kw: _orig_wge(*a, **(kw | {"threadsize": ops_qcom.mesa.THREAD128}))
      try:
        ret = _orig_exec(self, call, prg)
        if dep_mode > 0:
          if w_has_glob:
            self._dt_w_glob.extend(w_ivs)
          else:
            self._dt_w_uav.extend(w_ivs)
          self._dt_reads.extend(r_ivs)
        return ret
      finally:
        self.reg = orig_reg
        self.cmd = orig_cmd
        self._cache_flush = orig_cf
        if is_t128m:
          ops_qcom.qreg.a6xx_sp_cs_cntl_0 = _orig_cntl0
          ops_qcom.qreg.a6xx_sp_cs_wge_cntl = _orig_wge

    cast(Any, ops_qcom.QCOMComputeQueue).exec = _qcom_exec
    cast(Any, ops_qcom.QCOMComputeQueue).signal = _qcom_signal
    cast(Any, ops_qcom.QCOMComputeQueue).wait = _qcom_wait
    cast(Any, ops_qcom.QCOMComputeQueue).timestamp = _qcom_timestamp
    cast(Any, ops_qcom.QCOMComputeQueue).memory_barrier = _qcom_membar
