"""General Adreno A6xx (a630) THREAD128 + MERGEDREGS FP16-accumulated GEMM compiler.

Rewrites eligible tinygrad QCOMCL 2D image2d_t reduction kernels (4x8 and 8x8 tiles)
into tight hand-scheduled A6xx ISA using:
  - THREAD128 + MERGEDREGS (unlocks double-rate FP16 ALU on Adreno 630)
  - Vectorized (rpt3)mad.f16 inner loop with alias-free register allocation
    (eff <= 16 -> 3 waves/SP for 8x8; eff <= 12 -> 4 waves/SP for 4x8)
  - General float32 epilogue codegen (pure, bias, residual, scale, GELU, erf-GELU, SiLU)

Falls back cleanly (returns None) whenever a kernel does not strictly match all invariants.
"""

from __future__ import annotations

import ast
import contextlib
import itertools
import math
import re
import struct
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast

# Magic tag embedded in unused header padding of patched QCOM libs so QCOMProgramData
# knows to enable THREAD128 + MERGEDREGS when encoding SP_CS_CNTL_0 / SP_CS_WGE_CNTL.
A6XX_T128_MERG_MAGIC = b"TG_A6XX_T128M!"
# and in the mask of textures to bind as RGBA32_UINT that comes before it, the bit of the image that is written
WIDE_OUT = 1 << 15

# ---------------------------------------------------------------------------
# A6xx ISA encoders (verified against Mesa ir3 disas_adreno on Adreno 630)
# ---------------------------------------------------------------------------

def R(n: int, c: int = 0) -> int:
  return (n << 2) | c


def _f32_bits(v: float) -> int:
  return struct.unpack("<I", struct.pack("<f", float(v)))[0]


def nop(rpt: int = 0, sy: bool = False, ss: bool = False) -> int:
  return ((1 << 60) if sy else 0) | ((1 << 44) if ss else 0) | (rpt << 40)


def end_op() -> int:
  return 0x03000000_00000000


def br_p0(rel: int) -> int:
  return (0x00800000 << 32) | (rel & 0xFFFFFFFF)


def br_not_p0(rel: int) -> int:
  return (0x00900000 << 32) | (rel & 0xFFFFFFFF)


def mov_imm_s32(dst: int, imm: int, sy: bool = False, ss: bool = False) -> int:
  return (0x20554000 << 32) | ((1 << 60) if sy else 0) | ((1 << 44) if ss else 0) | (dst << 32) | (imm & 0xFFFFFFFF)


def mov_imm_f32(dst: int, val: float, sy: bool = False, ss: bool = False) -> int:
  return (0x20444000 << 32) | ((1 << 60) if sy else 0) | ((1 << 44) if ss else 0) | (dst << 32) | _f32_bits(val)


def mov_f32(dst: int, src: int, rpt: int = 0, sy: bool = False, ss: bool = False) -> int:
  return (
    (0x20044000 << 32)
    | ((1 << 60) if sy else 0)
    | ((1 << 44) if ss else 0)
    | (rpt << 40)
    | (dst << 32)
    | src
  )


def mov_f16_imm0(dst: int) -> int:
  return (0x20400000 << 32) | (dst << 32)


def mov_f16(dst: int, src: int, rpt: int = 0) -> int:
  return (0x20000000 << 32) | (rpt << 40) | (dst << 32) | src


def cov_f16f32(dst: int, src: int, rpt: int = 3, sy: bool = False, ss: bool = False) -> int:
  return (
    (0x20004000 << 32)
    | ((1 << 60) if sy else 0)
    | ((1 << 44) if ss else 0)
    | ((1 << 43) if rpt else 0)
    | (rpt << 40)
    | (dst << 32)
    | src
  )


def add_s_reg(dst: int, s0: int, s1: int, ss: bool = False, sy: bool = False) -> int:
  return (0x42300000 << 32) | ((1 << 60) if sy else 0) | ((1 << 44) if ss else 0) | (dst << 32) | (s1 << 16) | s0


def add_s_imm(dst: int, s0: int, imm: int, ss: bool = False, sy: bool = False) -> int:
  assert -512 <= imm <= 511, f"add_s_imm out of 10-bit signed range: {imm}"
  return (
    (0x42300000 << 32)
    | ((1 << 60) if sy else 0)
    | ((1 << 44) if ss else 0)
    | (dst << 32)
    | (1 << 29)
    | ((imm & 0x7FF) << 16)
    | s0
  )


def add_s_const(dst: int, s0: int, creg: int) -> int:
  return (0x42300000 << 32) | (dst << 32) | (s0 << 16) | (1 << 12) | creg


def mul_u24_reg(dst: int, s0: int, s1: int) -> int:
  return (0x46100000 << 32) | (dst << 32) | (s1 << 16) | s0


def mul_u24_imm(dst: int, s0: int, imm: int) -> int:
  assert -512 <= imm <= 511, f"mul_u24_imm out of range: {imm}"
  return (0x46100000 << 32) | (dst << 32) | (1 << 29) | ((imm & 0x7FF) << 16) | s0


def shl_b_imm(dst: int, s0: int, sh: int, ss: bool = False) -> int:
  return (0x46D00000 << 32) | ((1 << 44) if ss else 0) | (dst << 32) | (1 << 29) | ((sh & 0x7FF) << 16) | s0


def shr_b_imm(dst: int, s0: int, sh: int, ss: bool = False) -> int:
  return (0x46F00000 << 32) | ((1 << 44) if ss else 0) | (dst << 32) | (1 << 29) | ((sh & 0x7FF) << 16) | s0


def and_b_imm(dst: int, s0: int, imm: int, ss: bool = False) -> int:
  assert 0 <= imm <= 1023
  return (0x43900000 << 32) | ((1 << 44) if ss else 0) | (dst << 32) | (1 << 29) | ((imm & 0x7FF) << 16) | s0


def or_b_reg(dst: int, s0: int, s1: int, ss: bool = False) -> int:
  return (0x43B00000 << 32) | ((1 << 44) if ss else 0) | (dst << 32) | (s1 << 16) | s0


def or_b_imm(dst: int, s0: int, imm: int, ss: bool = False, sy: bool = False) -> int:
  assert 0 <= imm <= 1023
  return (
    (0x43B00000 << 32)
    | ((1 << 60) if sy else 0)
    | ((1 << 44) if ss else 0)
    | (dst << 32)
    | (1 << 29)
    | ((imm & 0x7FF) << 16)
    | s0
  )


def cmps_eq_imm(s0: int, imm: int) -> int:
  assert -512 <= imm <= 511
  return (0x42B400F8 << 32) | (1 << 29) | ((imm & 0x7FF) << 16) | s0


def cmps_ne_imm(s0: int, imm: int) -> int:
  assert -512 <= imm <= 511
  return (0x42BC00F8 << 32) | (1 << 29) | ((imm & 0x7FF) << 16) | s0


def nop_jp() -> int:
  return 0x08000000_00000000


def bar_jp() -> int:
  return 0xE8980000_00000000


def fence_op() -> int:
  return 0xF0000000_00000000


def stl_u32_4(off_r: int, val_r: int, sy: bool = False) -> int:
  return (0xC1060100 << 32) | ((1 << 60) if sy else 0) | (off_r << 41) | 0x04800000 | (val_r << 1)


def ldl_u32_4(dst_r: int, off_r: int, imm_off: int = 0) -> int:
  return (0xC0460000 << 32) | (dst_r << 32) | 0x04800001 | (off_r << 14) | ((imm_off & 0x1FFF) << 1)


def stl_u32_2(off_r: int, val_r: int, sy: bool = False) -> int:
  return (0xC1060100 << 32) | ((1 << 60) if sy else 0) | (off_r << 41) | 0x02800000 | (val_r << 1)


def ldl_u32_2(dst_r: int, off_r: int, imm_off: int = 0) -> int:
  return (0xC0460000 << 32) | (dst_r << 32) | 0x02800001 | (off_r << 14) | ((imm_off & 0x1FFF) << 1)


def add_f16(dst_hr: int, s0_hr: int, s1_hr: int, sy: bool = False) -> int:
  return (0x40000000 << 32) | ((1 << 60) if sy else 0) | (dst_hr << 32) | (s1_hr << 16) | s0_hr


def add_f16_rpt3(dst_hr: int, s0_hr: int, s1_hr: int, sy: bool = False) -> int:
  return (0x40000B00 << 32) | ((1 << 60) if sy else 0) | (1 << 51) | (dst_hr << 32) | (s1_hr << 16) | s0_hr


def mad_f16_vec4(dst_hr: int, s0_hr: int, s1_hr: int, s2_hr: int, sy: bool = False, ss: bool = False) -> int:
  return mad_f16_rpt3(dst_hr, s0_hr, s1_hr, s2_hr, sy=sy, ss=ss) | (1 << 43)


def f16_of_f32(dst_h: int, src: int, scale: int, t: int) -> list[list[int]]:
  """Four half floats like an image write makes them from floats: toward zero, and with the ones below 2^-14, which a cov makes zero.

  `t` is a full register for temporary results, and `scale` has 2^24. Each step needs the results of the one before.
  """
  cov = (1 << 61) | (1 << 50) | (1 << 43) | (3 << 40)
  h, big = 2 * t, 2 * t + 4

  def half(opc: int, dst: int, s0: int, s1: int) -> int:
    return (1 << 62) | (opc << 53) | (1 << 43) | (3 << 40) | (dst << 32) | (s1 << 16) | s0

  return [
    [mul_f32_vec4(t, src | 1 << 15, scale, s1_vec=False)],
    # the bits of a small one are its size in steps of 2^-24, and larger ones stay above 1023
    [cov | (2 << 46) | (dst_h << 32) | t],
    [cov | (h << 32) | src, half(0x37, big, dst_h, 10) | (1 << 29)],
    [half(0x1D, dst_h, dst_h, h) | (1 << 51)],
    # sel.b16: the cov's bits if it isn't small, and otherwise its sign with the others
    [(3 << 61) | (8 << 55) | (1 << 43) | (big << 47) | (3 << 40) | (dst_h << 32) | (1 << 29) | (dst_h << 16) | (1 << 15) | h],
  ]


def isam_f16(dst_hr: int, coord_r: int, tex_idx: int) -> int:
  return (0xA0000F00 << 32) | (dst_hr << 32) | (tex_idx << 25) | (coord_r << 1) | 1


def isam_f32(dst_r: int, coord_r: int, tex_idx: int) -> int:
  return (0xA0001F00 << 32) | (dst_r << 32) | (tex_idx << 25) | (coord_r << 1) | 1


def isam_u32(dst_r: int, coord_r: int, tex_idx: int) -> int:
  """One 128-bit texel into a full vec4. Through a RGBA32_UINT view that's two neighbouring RGBA16F texels, bit for bit."""
  return (0xA0003F00 << 32) | (dst_r << 32) | (tex_idx << 25) | (coord_r << 1) | 1


def mad_f16_rpt3(dst_hr: int, s0_hr: int, s1_hr: int, s2_hr: int, sy: bool = False, ss: bool = False) -> int:
  return (
    (0x63000000 << 32)
    | ((1 << 60) if sy else 0)
    | ((1 << 44) if ss else 0)
    | (s1_hr << 47)
    | (3 << 40)
    | (dst_hr << 32)
    | (1 << 29)
    | (s2_hr << 16)
    | (1 << 15)
    | s0_hr
  )


def add_f32(dst: int, s0: int, s1: int, sy: bool = False, ss: bool = False) -> int:
  return (0x40100000 << 32) | ((1 << 60) if sy else 0) | ((1 << 44) if ss else 0) | (dst << 32) | (s1 << 16) | s0


def mul_f32(dst: int, s0: int, s1: int, sy: bool = False, ss: bool = False) -> int:
  return (0x40700000 << 32) | ((1 << 60) if sy else 0) | ((1 << 44) if ss else 0) | (dst << 32) | (s1 << 16) | s0


def mad_f32(dst: int, s0: int, s1: int, s2: int, sy: bool = False, ss: bool = False) -> int:
  return (
    (0x63800000 << 32)
    | ((1 << 60) if sy else 0)
    | ((1 << 44) if ss else 0)
    | (s1 << 47)
    | (dst << 32)
    | (s2 << 16)
    | s0
  )


def rcp_f32(dst: int, s0: int, ss: bool = False) -> int:
  return (0x80100000 << 32) | ((1 << 44) if ss else 0) | (dst << 32) | s0


def exp2_f32(dst: int, s0: int, ss: bool = False) -> int:
  return (0x80700000 << 32) | ((1 << 44) if ss else 0) | (dst << 32) | s0


def cmps_f_lt(dst: int, s0: int, s1: int) -> int:
  return (0x40B00000 << 32) | (dst << 32) | (s1 << 16) | s0


def cmps_f_gt(dst: int, s0: int, s1: int) -> int:
  return (0x40B20000 << 32) | (dst << 32) | (s1 << 16) | s0


def sel_b32(dst: int, s0: int, s1: int, s2: int) -> int:
  return (0x64800000 << 32) | (s1 << 47) | (dst << 32) | (s2 << 16) | s0


def mov_f32_vec4(dst: int, src: int, broadcast: bool = False) -> int:
  return (0x20044300 << 32) | ((1 << 43) if not broadcast else 0) | (dst << 32) | src


def add_f32_vec4(dst: int, s0: int, s1: int, s1_vec: bool = True, sy: bool = False, ss: bool = False) -> int:
  return (
    (0x40100B00 << 32)
    | ((1 << 60) if sy else 0)
    | ((1 << 44) if ss else 0)
    | ((1 << 51) if s1_vec else 0)
    | (dst << 32)
    | (s1 << 16)
    | s0
  )


def mul_f32_vec4(dst: int, s0: int, s1: int, s1_vec: bool = True, sy: bool = False, ss: bool = False) -> int:
  return (
    (0x40700B00 << 32)
    | ((1 << 60) if sy else 0)
    | ((1 << 44) if ss else 0)
    | ((1 << 51) if s1_vec else 0)
    | (dst << 32)
    | (s1 << 16)
    | s0
  )


def cmps_f_lt_vec4(dst: int, s0: int, s1: int, s1_vec: bool = True) -> int:
  return (0x40B00B00 << 32) | ((1 << 51) if s1_vec else 0) | (dst << 32) | (s1 << 16) | s0


def cmps_f_gt_vec4(dst: int, s0: int, s1: int, s1_vec: bool = True) -> int:
  return (0x40B20B00 << 32) | ((1 << 51) if s1_vec else 0) | (dst << 32) | (s1 << 16) | s0


def mad_f32_vec4(
  dst: int, s0: int, s1: int, s2: int, s0_vec: bool = True, s1_vec: bool = True, s2_vec: bool = True
) -> int:
  return (
    (0x63800300 << 32)
    | ((1 << 43) if s0_vec else 0)
    | (s1 << 47)
    | (dst << 32)
    | ((1 << 29) if s2_vec else 0)
    | (s2 << 16)
    | ((1 << 15) if s1_vec else 0)
    | s0
  )


def sel_b32_vec4(
  dst: int, s0: int, s1: int, s2: int, s0_vec: bool = True, s1_vec: bool = True, s2_vec: bool = True
) -> int:
  return (
    (0x64800300 << 32)
    | ((1 << 43) if s0_vec else 0)
    | (s1 << 47)
    | (dst << 32)
    | ((1 << 29) if s2_vec else 0)
    | (s2 << 16)
    | ((1 << 15) if s1_vec else 0)
    | s0
  )


def stib_f32_4(val_r: int, coord_r: int, ibo_idx: int = 0) -> int:
  return (0xC0220000 << 32) | (val_r << 32) | (coord_r << 24) | 0x00677A00 | ibo_idx


def stib_u32_4(val_r: int, coord_r: int, ibo_idx: int = 0) -> int:
  return stib_f32_4(val_r, coord_r, ibo_idx) | (1 << 50)


# ---------------------------------------------------------------------------
# OpenCL C expression normalizer & AST parser
# ---------------------------------------------------------------------------

_C_FLOAT_RE = re.compile(r"(?<![A-Za-z0-9_])(\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?f\b")
_C_TERNARY_RE = re.compile(r"\(\(([^()?]+)\)\?([^?:]+):([^?:]+)\)")


def _c_expr_to_py(expr: str) -> str:
  s = expr.strip()
  # Replace *(buf0+N) with __buf0_N
  s = re.sub(r"\*\(buf0\+(\d+)\)", r"__buf0_\1", s)
  # Strip C float suffixes (e.g. 1.0f -> 1.0)
  s = _C_FLOAT_RE.sub(lambda m: m.group(0)[:-1], s)
  # Strip harmless C casts like ((float)(...)) or (half)(...)
  s = re.sub(r"\(\s*(?:float|half|int)\s*\)", "", s)
  # Handle C ternary ((cond)?a:b) -> _tern(cond, a, b) iteratively (innermost first)
  while "?" in s:
    ns = _C_TERNARY_RE.sub(r"_tern(\1, \2, \3)", s)
    if ns == s:
      # Fallback for non-parenthesized ternary: (cond?a:b)
      ns = re.sub(r"\(([^()?]+)\?([^?:]+):([^?:]+)\)", r"_tern(\1, \2, \3)", s)
      if ns == s:
        raise ValueError(f"Unsupported ternary in expression: {expr}")
    s = ns
  return s


def _parse_c_expr(expr: str) -> ast.expr:
  return ast.parse(_c_expr_to_py(expr), mode="eval").body


def _split_top_args(s: str) -> list[str]:
  args: list[str] = []
  depth = 0
  cur: list[str] = []
  for ch in s:
    if ch == "," and depth == 0:
      args.append("".join(cur).strip())
      cur = []
    else:
      if ch in "([":
        depth += 1
      elif ch in ")]":
        depth -= 1
      cur.append(ch)
  if cur:
    args.append("".join(cur).strip())
  return args


def _strip_outer_parens(s: str) -> str:
  s = s.strip()
  while s.startswith("(") and s.endswith(")"):
    depth = 0
    ok = True
    for i, ch in enumerate(s):
      if ch == "(":
        depth += 1
      elif ch == ")":
        depth -= 1
        if depth == 0 and i < len(s) - 1:
          ok = False
          break
    if ok:
      s = s[1:-1].strip()
    else:
      break
  return s


# ---------------------------------------------------------------------------
# Parsed GEMM specification
# ---------------------------------------------------------------------------

@dataclass
class _ImgRead:
  var: str
  tex_idx: int
  x_ast: ast.expr
  y_ast: ast.expr


@dataclass
class _ImgWrite:
  x_ast: ast.expr
  y_ast: ast.expr
  lane_asts: tuple[ast.expr, ast.expr, ast.expr, ast.expr]


@dataclass
class _GemmSpec:
  u_m: int  # 8 or 4
  u_n: int  # 8
  k_iters: int
  dims: dict[str, int]  # e.g. {"gidx0": 12, "lidx0": 16, "lidx1": 8}
  tex_a: int
  tex_b: int
  a_base_x: ast.expr  # affine in gidx/lidx (at Lidx0=0, rr=0)
  a_row_dx: list[int]  # length u_m (relative to a_base_x, a_row_dx[0] == 0)
  a_row_dy: list[int]  # length u_m (relative to a_base_y, a_row_dy[0] == 0)
  a_base_y: ast.expr  # affine in gidx/lidx (at Lidx0=0, rr=0)
  a_dk_x: int  # step per Lidx0 (usually 1)
  b_base_x: list[ast.expr]  # length 2 (lo, hi at Lidx0=0, kk=0)
  b_base_y: list[ast.expr]  # length 2 (lo, hi)
  b_dk_x: int  # step per Lidx0 (usually 4)
  b_kk_dx: tuple[int, int, int, int]  # offsets for kk=0..3 (usually (0,1,2,3))
  # Nested reduce loops ordered innermost FIRST: [(iters, a_dx, a_dy, b_dx), ...] (len 1..3; a_dy==0 for loops[0])
  loops: list[tuple[int, int, int, int]]
  # Maps buf0 index -> (rr, half_n, lane) where rr in 0..u_m-1, half_n in 0..1, lane in 0..3
  buf_map: dict[int, tuple[int, int, int]]
  # Epilogue definitions (in order)
  int_defs: dict[str, ast.expr]
  ep_reads: dict[str, _ImgRead]
  ep_float_defs: dict[str, ast.expr]
  writes: list[_ImgWrite]
  splitk_lidx: str | None = None
  dot_mode: bool = False
  # Steps of B's y per Lidx0 and for kk=0..3, if its rows are steps of k (only for ROWS IN CONSTANTS)
  b_dk_y: int = 0
  b_kk_dy: tuple[int, ...] = (0, 0, 0, 0)


def _substitute_int_vars(node: ast.expr, int_defs: dict[str, ast.expr]) -> ast.expr:
  class _Sub(ast.NodeTransformer):
    def visit_Name(self, n: ast.Name) -> ast.AST:
      if n.id in int_defs:
        return self.visit(int_defs[n.id])
      return n

  return _Sub().visit(node)


def _eval_int_ast(node: ast.expr, env: dict[str, int]) -> int:
  if isinstance(node, ast.Constant) and isinstance(node.value, int):
    return int(node.value)
  if isinstance(node, ast.Name):
    return env[node.id]
  if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
    return -_eval_int_ast(node.operand, env)
  if isinstance(node, ast.BinOp):
    a = _eval_int_ast(node.left, env)
    b = _eval_int_ast(node.right, env)
    if isinstance(node.op, ast.Add):
      return a + b
    if isinstance(node.op, ast.Sub):
      return a - b
    if isinstance(node.op, ast.Mult):
      return a * b
    if isinstance(node.op, ast.LShift):
      return a << b
    if isinstance(node.op, ast.RShift):
      return a >> b
    if isinstance(node.op, ast.BitAnd):
      return a & b
    if isinstance(node.op, ast.BitOr):
      return a | b
    if isinstance(node.op, ast.FloorDiv):
      return a // b
    if isinstance(node.op, ast.Mod):
      return a % b
  raise ValueError(f"Unsupported int AST node: {ast.dump(node)}")


def _extract_loops_coeffs(
  node: ast.expr, dims: dict[str, int], loop_vars: list[str]
) -> tuple[ast.expr, list[int]]:
  """Split an integer expr `f(ids, L0, L1, ...)` into `(f(ids, 0, ...), [d_L0, d_L1, ...])` with exact linearity check."""
  pts = [
    dict.fromkeys(dims, 0),
    {k: max(0, v - 1) for k, v in dims.items()},
    {k: v // 2 for k, v in dims.items()},
  ]
  zeros = dict.fromkeys(loop_vars, 0)
  dks: list[int] = []
  for lv in loop_vars:
    dk_seen: int | None = None
    for pt in pts:
      v0 = _eval_int_ast(node, pt | zeros)
      v1 = _eval_int_ast(node, pt | zeros | {lv: 1})
      v2 = _eval_int_ast(node, pt | zeros | {lv: 2})
      dk = v1 - v0
      if v2 - v1 != dk:
        raise ValueError(f"Non-linear in {lv}")
      if dk_seen is None:
        dk_seen = dk
      elif dk != dk_seen:
        raise ValueError(f"{lv} stride depends on thread ID")
    assert dk_seen is not None
    dks.append(dk_seen)
  # Check separability across pairs of loop vars
  for i in range(len(loop_vars)):
    for j in range(i + 1, len(loop_vars)):
      pt = pts[1]
      v00 = _eval_int_ast(node, pt | zeros)
      v11 = _eval_int_ast(node, pt | zeros | {loop_vars[i]: 1, loop_vars[j]: 1})
      if v11 != v00 + dks[i] + dks[j]:
        raise ValueError("Non-separable loop vars")

  lv_set = set(loop_vars)

  class _ZeroL(ast.NodeTransformer):
    def visit_Name(self, n: ast.Name) -> ast.AST:
      if n.id in lv_set:
        return ast.Constant(value=0)
      return n

  base = _ZeroL().visit(ast.fix_missing_locations(ast.parse(ast.unparse(node), mode="eval").body))
  return base, dks


def _const_diff(a: ast.expr, b: ast.expr, dims: dict[str, int]) -> int | None:
  """Return constant integer (a - b) if identical across all thread IDs, else None."""
  pts = [
    dict.fromkeys(dims, 0),
    {k: max(0, v - 1) for k, v in dims.items()},
    {k: v // 2 for k, v in dims.items()},
  ]
  for k, v in dims.items():
    if v > 1:
      p = dict.fromkeys(dims, 0)
      p[k] = 1
      pts.append(p)
  d0 = _eval_int_ast(a, pts[0]) - _eval_int_ast(b, pts[0])
  for p in pts[1:]:
    if _eval_int_ast(a, p) - _eval_int_ast(b, p) != d0:
      return None
  return d0


def _parse_kernel(src: str) -> _GemmSpec | None:
  """Parse a tinygrad QCOMCL 4x8 or 8x8 image2d_t GEMM kernel."""
  lines = src.splitlines()
  hdr = next((l for l in lines if "__kernel void " in l), None)
  if hdr is None:
    return None

  # Must only have image2d_t params (1 write_only data0 + N read_only texs); no __global pointers
  m_params = re.search(r"__kernel void \w+\(([^)]+)\)", hdr)
  if not m_params:
    return None
  params = [p.strip() for p in m_params.group(1).split(",")]
  tex_map: dict[str, int] = {}
  ibo_name: str | None = None
  tex_idx = 0
  for p in params:
    toks = p.split()
    if len(toks) == 3 and toks[0] == "write_only" and toks[1] == "image2d_t":
      if ibo_name is not None:
        return None
      ibo_name = toks[2]
    elif len(toks) == 3 and toks[0] == "read_only" and toks[1] == "image2d_t":
      tex_map[toks[2]] = tex_idx
      tex_idx += 1
    else:
      return None
  if ibo_name is None or tex_idx < 2:
    return None

  # Check accumulator buffer size: 4 (1x4), 8 (1x8), 16 (4x4), 32 (4x8), or 64 (8x8)
  # Also detect Split-K local-memory reduction (`float buf1[N]` + `__local float` + `barrier(CLK_LOCAL_MEM_FENCE)`)!
  m_buf0 = re.search(r"float buf0\[(\d+)\];", src)
  if not m_buf0:
    return None
  buf_sz = int(m_buf0.group(1))
  is_splitk = "__local float" in src and "barrier(CLK_LOCAL_MEM_FENCE);" in src
  if is_splitk:
    m_buf1 = re.search(r"float buf1\[(\d+)\];", src)
    if not m_buf1 or int(m_buf1.group(1)) != buf_sz or re.search(r"(?<!__local )float buf2\[", src):
      return None
    acc_buf_name = "buf1"
  else:
    if "__local" in src or "barrier(" in src or "float buf1[" in src:
      return None
    acc_buf_name = "buf0"

  if buf_sz == 4:
    u_m, u_n = 1, 4
  elif buf_sz == 8:
    u_m, u_n = 1, 8
  elif buf_sz == 16:
    u_m, u_n = 4, 4
  elif buf_sz == 24:
    u_m, u_n = 3, 8
  elif buf_sz == 32:
    u_m, u_n = 4, 8
  elif buf_sz == 64:
    u_m, u_n = 8, 8
  elif buf_sz == 48:
    u_m, u_n = 12, 4
  else:
    return None
  if is_splitk and u_m in (3, 8):
    return None
  if u_m == 1 and not is_splitk:
    return None
  if u_m == 4 and u_n == 8 and not is_splitk and src[: src.rfind("}", 0, src.find("write_imagef"))].count("read_imagef(") == 33:
    u_m, u_n = 1, 32
  if (u_m, u_n) == (8, 8) and src[: src.rfind("}", 0, src.find("write_imagef"))].count("read_imagef(") == 20:
    u_m, u_n = 16, 4
  n_bgroups = u_n // 4  # 1 for 1x4/4x4, 2 for 1x8/4x8/8x8

  # For Split-K, locate `barrier(CLK_LOCAL_MEM_FENCE);` so we separate the MAC loop nest from the local-reduce loop
  barrier_line = -1
  if is_splitk:
    barrier_line = next((i for i, l in enumerate(lines) if "barrier(CLK_LOCAL_MEM_FENCE);" in l), -1)
    if barrier_line < 0:
      return None

  # Extract 1..3 perfectly nested reduction loops (before barrier_line if Split-K)
  scan_end = barrier_line if is_splitk else len(lines)
  loop_hdrs: list[tuple[int, str, int]] = []
  for i in range(scan_end):
    l = lines[i]
    if "for (" in l:
      m_l = re.match(r"\s*for \(int (Lidx\d+) = 0; \1 < (\d+); \1\+\+\) \{", l)
      if not m_l:
        return None
      loop_hdrs.append((i, m_l.group(1), int(m_l.group(2))))
  if not (1 <= len(loop_hdrs) <= 3):
    return None
  if is_splitk and len(loop_hdrs) != 1:
    return None
  loop_start_line = loop_hdrs[0][0]
  loop_vars = [lv for _, lv, _ in loop_hdrs]
  loop_counts = [cnt for _, _, cnt in loop_hdrs]
  tot_k = 1
  for cnt in loop_counts:
    tot_k *= cnt
  min_k = 2 if (is_splitk and u_m == 1) else (4 if is_splitk else 8)
  if tot_k < min_k or tot_k > 1024 or any(c < 2 for c in loop_counts):
    return None
  # Find matching outer closing brace by brace depth from outer loop header
  depth = 0
  loop_end_line: int | None = None
  for i in range(loop_start_line, scan_end):
    depth += lines[i].count("{") - lines[i].count("}")
    if depth == 0:
      loop_end_line = i
      break
  if loop_end_line is None:
    return None
  inner_hdr_lines = {idx for idx, _, _ in loop_hdrs}
  closing_braces = 0
  for i in range(loop_end_line, loop_start_line, -1):
    if lines[i].strip() == "}":
      closing_braces += 1
    else:
      break
  if closing_braces < len(loop_hdrs):
    return None
  body_end_line = loop_end_line - len(loop_hdrs) + 1

  # Parse prologue IDs and int defs
  dims: dict[str, int] = {}
  int_defs: dict[str, ast.expr] = {}
  for l in lines[:loop_start_line]:
    s = l.strip()
    m_id = re.match(r"int (gidx[012]|lidx[012]) = get_(?:group|local)_id\((\d)\);\s*/\*\s*(\d+)\s*\*/", s)
    if m_id:
      dims[m_id.group(1)] = int(m_id.group(3))
      continue
    m_int = re.match(r"int (alu\d+) = (.+);", s)
    if m_int:
      int_defs[m_int.group(1)] = _substitute_int_vars(_parse_c_expr(m_int.group(2)), int_defs)
      continue
    if s.startswith(f"*({acc_buf_name}+") and s.endswith("= 0.0f;"):
      continue
  if not dims:
    return None

  # Total packed lidx bits must fit in 8 bits (lidx0*lidx1*lidx2 <= 256)
  lidx_bits = sum((dims[k] - 1).bit_length() for k in ("lidx0", "lidx1", "lidx2") if k in dims)
  if lidx_bits > 8:
    return None

  # Parse loop body: int alus, read_imagef, and MAC updates
  loop_int_defs = dict(int_defs)
  loop_reads: dict[str, _ImgRead] = {}
  mac_terms: dict[int, list[tuple[str, int, str, int]]] = {}
  lane_idx = {"x": 0, "y": 1, "z": 2, "w": 3}

  mac_re = re.compile(rf"\*\({acc_buf_name}\+(\d+)\) = \(\(\*\({acc_buf_name}\+(\d+)\)\)\+(.+)\);")
  for li_idx in range(loop_start_line + 1, body_end_line):
    if li_idx in inner_hdr_lines:
      continue
    s = lines[li_idx].strip()
    if not s:
      continue
    m_int = re.match(r"int (alu\d+) = (.+);", s)
    if m_int:
      loop_int_defs[m_int.group(1)] = _substitute_int_vars(_parse_c_expr(m_int.group(2)), loop_int_defs)
      continue
    m_rd = re.match(r"float4 (val\d+) = read_imagef\((\w+), smp, \(int2\)\((.+)\)\);", s)
    if m_rd:
      var, tname, coord_s = m_rd.group(1), m_rd.group(2), m_rd.group(3)
      if tname not in tex_map:
        return None
      xy = _split_top_args(coord_s)
      if len(xy) != 2:
        return None
      x_ast = _substitute_int_vars(_parse_c_expr(xy[0]), loop_int_defs)
      y_ast = _substitute_int_vars(_parse_c_expr(xy[1]), loop_int_defs)
      loop_reads[var] = _ImgRead(var, tex_map[tname], x_ast, y_ast)
      continue
    m_mac = mac_re.match(s)
    if m_mac:
      bidx = int(m_mac.group(1))
      if bidx != int(m_mac.group(2)):
        return None
      prods = re.findall(r"\((val\d+)\.([xyzw])\*(val\d+)\.([xyzw])\)", m_mac.group(3))
      if len(prods) != 4:
        return None
      mac_terms[bidx] = [(a, lane_idx[ac], b, lane_idx[bc]) for a, ac, b, bc in prods]
      continue
    return None

  if len(mac_terms) != buf_sz or len(loop_reads) != u_m + u_n:
    return None

  # Identify A vs B: supports both outer-product GEMM (a.k * b_k.lane) and dot-product B=1 GEMV (a.k * b_lane.k)!
  a_vals_set: set[str] = set()
  b_groups: dict[tuple[str, str, str, str], int] = {}
  raw_buf_map: dict[int, tuple[str, tuple[str, str, str, str], int]] = {}
  dot_mode = False

  if u_m == 1 and all(
    len({p[0] for p in prods}) == 1
    and len({p[2] for p in prods}) == 1
    and all(p[1] == p[3] for p in prods)
    and sorted(p[1] for p in prods) == [0, 1, 2, 3]
    for prods in mac_terms.values()
  ):
    var_cnt: dict[str, int] = {}
    for prods in mac_terms.values():
      v0, v1 = prods[0][0], prods[0][2]
      var_cnt[v0] = var_cnt.get(v0, 0) + 1
      var_cnt[v1] = var_cnt.get(v1, 0) + 1
    a_cands = [v for v, c in var_cnt.items() if c == u_n]
    if len(a_cands) != 1:
      return None
    a_var = a_cands[0]
    b_by_bidx: dict[int, str] = {}
    for bidx, prods in mac_terms.items():
      v0, v1 = prods[0][0], prods[0][2]
      b_by_bidx[bidx] = v1 if v0 == a_var else v0
    if len(set(b_by_bidx.values())) != u_n or any(i not in b_by_bidx for i in range(u_n)):
      return None
    a_vals_set.add(a_var)
    for g in range(n_bgroups):
      bt = (b_by_bidx[g * 4 + 0], b_by_bidx[g * 4 + 1], b_by_bidx[g * 4 + 2], b_by_bidx[g * 4 + 3])
      b_groups[bt] = g
      for lane in range(4):
        raw_buf_map[g * 4 + lane] = (a_var, bt, lane)
    dot_mode = True
  else:
    for bidx, prods in mac_terms.items():
      # Determine whether first factor is constant var (A) with distinct lanes 0..3
      v0s = [p[0] for p in prods]
      c0s = [p[1] for p in prods]
      v1s = [p[2] for p in prods]
      c1s = [p[3] for p in prods]
      if len(set(v0s)) == 1 and sorted(c0s) == [0, 1, 2, 3] and len(set(c1s)) == 1 and len(set(v1s)) == 4:
        a_var = v0s[0]
        # Order B vars by k = 0,1,2,3
        b_by_k = {c0: v1 for _, c0, v1, _ in prods}
        b_tup = (b_by_k[0], b_by_k[1], b_by_k[2], b_by_k[3])
        out_lane = c1s[0]
      elif len(set(v1s)) == 1 and sorted(c1s) == [0, 1, 2, 3] and len(set(c0s)) == 1 and len(set(v0s)) == 4:
        a_var = v1s[0]
        b_by_k = {c1: v0 for v0, _, _, c1 in prods}
        b_tup = (b_by_k[0], b_by_k[1], b_by_k[2], b_by_k[3])
        out_lane = c0s[0]
      else:
        return None
      a_vals_set.add(a_var)
      if b_tup not in b_groups:
        b_groups[b_tup] = len(b_groups)
      raw_buf_map[bidx] = (a_var, b_tup, out_lane)

  if len(a_vals_set) != u_m or len(b_groups) != n_bgroups:
    return None

  # Verify all A loads come from same texture and are linear in all loop_vars
  a_texs = {loop_reads[v].tex_idx for v in a_vals_set}
  if len(a_texs) != 1:
    return None
  tex_a = next(iter(a_texs))

  a_info: list[tuple[str, ast.expr, ast.expr, tuple[int, ...], tuple[int, ...]]] = []
  for v in a_vals_set:
    rd = loop_reads[v]
    try:
      x0, dkxs = _extract_loops_coeffs(rd.x_ast, dims, loop_vars)
      y0, dkys = _extract_loops_coeffs(rd.y_ast, dims, loop_vars)
    except ValueError:
      return None
    if any(not (-512 <= d <= 511) for d in dkxs + dkys):
      return None
    a_info.append((v, x0, y0, tuple(dkxs), tuple(dkys)))
  if len({(x[3], x[4]) for x in a_info}) != 1:
    return None
  a_dxs_raw, a_dys_raw = a_info[0][3], a_info[0][4]

  # Verify all A rows have constant (dy, dx) offsets relative to each other, and sort by (dy, dx).
  ref_x0, ref_y0 = a_info[0][1], a_info[0][2]
  a_rel: list[tuple[int, int, str, ast.expr, ast.expr]] = []
  for v, x0, y0, _, _ in a_info:
    dx = _const_diff(x0, ref_x0, dims)
    dy = _const_diff(y0, ref_y0, dims)
    if dx is None or dy is None:
      return None
    a_rel.append((dy, dx, v, x0, y0))
  a_rel.sort(key=lambda t: (t[0], t[1]))
  a_base_x, a_base_y = a_rel[0][3], a_rel[0][4]
  dy0, dx0 = a_rel[0][0], a_rel[0][1]
  ordered_a_vars = [t[2] for t in a_rel]
  a_row_dx = [t[1] - dx0 for t in a_rel]
  a_row_dy = [t[0] - dy0 for t in a_rel]
  if any(not (-512 <= d <= 511) for d in a_row_dy):
    return None
  a_var_to_rr = {v: i for i, v in enumerate(ordered_a_vars)}

  # Verify all B loads (4 for 4x4, 8 for 4x8/8x8) come from same texture, linear in all loop_vars (b_dy == 0)
  b_tups = list(b_groups.keys())
  b_all_vars = [v for tup in b_tups for v in tup]
  if len(set(b_all_vars)) != u_n:
    return None
  b_texs = {loop_reads[v].tex_idx for v in b_all_vars}
  if len(b_texs) != 1:
    return None
  tex_b = next(iter(b_texs))

  b_base_x: list[ast.expr] = []
  b_base_y: list[ast.expr] = []
  b_dxs_raw: tuple[int, ...] | None = None
  b_kk_dx: tuple[int, int, int, int] | None = None
  b_kk_dy: tuple[int, ...] = (0, 0, 0, 0)
  for tup in b_tups:
    k_xs: list[ast.expr] = []
    k_ys: list[ast.expr] = []
    for v in tup:
      rd = loop_reads[v]
      try:
        x0, dkxs = _extract_loops_coeffs(rd.x_ast, dims, loop_vars)
        y0, dkys = _extract_loops_coeffs(rd.y_ast, dims, loop_vars)
      except ValueError:
        return None
      if any(d != 0 for d in dkys) and (u_m < 12 or len(loop_vars) != 1):
        return None
      if u_m < 12 and any(not (-512 <= d <= 511) for d in dkxs + dkys):  # the others have registers for the steps
        return None
      dkxs_t = tuple(dkxs + dkys)
      if b_dxs_raw is None:
        b_dxs_raw = dkxs_t
      elif dkxs_t != b_dxs_raw:
        return None
      k_xs.append(x0)
      k_ys.append(y0)
    # All 4 kk in a B half must share the same y, unless its rows are steps of k
    dys = [_const_diff(y, k_ys[0], dims) for y in k_ys]
    if u_m >= 12 and None not in dys:
      b_kk_dy = tuple(cast(list[int], dys))
    elif any(dys) or None in dys:
      return None
    dxs = tuple(_const_diff(k_xs[kk], k_xs[0], dims) for kk in range(4))
    if any(d is None or not (-512 <= d <= (2047 if u_m >= 12 else 511)) for d in dxs):
      return None
    dxs_i = (int(dxs[0]), int(dxs[1]), int(dxs[2]), int(dxs[3]))  # type: ignore[arg-type]
    if b_kk_dx is None:
      b_kk_dx = dxs_i
    elif dxs_i != b_kk_dx:
      return None
    b_base_x.append(k_xs[0])
    b_base_y.append(k_ys[0])
  assert b_dxs_raw is not None and b_kk_dx is not None

  # Order loops so the largest a_dy==0 loop is innermost (loops[0]); outer loops can step a_dy too!
  raw_loops = [(loop_counts[i], a_dxs_raw[i], a_dys_raw[i], b_dxs_raw[i]) for i in range(len(loop_vars))]
  raw_loops.sort(key=lambda t: (t[2] != 0, -t[0]))
  if raw_loops[0][2] != 0 and u_n != 32:  # only WAVE CONSTANTS can have a row's steps of k below each other in A
    return None
  # For multi-loop kernels, r1.z/r1.w hold outer counters so require a_row_dx within +/-511
  if len(raw_loops) > 1 and any(abs(d) > 511 for d in a_row_dx):
    return None
  k_iters = raw_loops[0][0]
  a_dk_x = raw_loops[0][1]
  b_dk_x = raw_loops[0][3]

  if len(b_base_x) == 1:
    b_base_x.append(b_base_x[0])
    b_base_y.append(b_base_y[0])

  # Verify b_base_y[0] and b_base_y[1] differ by a constant (so we only pack b_base_y[0] into r0.z!)
  by_diff = _const_diff(b_base_y[1], b_base_y[0], dims)
  if by_diff is None or not (-512 <= by_diff <= 511):
    return None
  # Check max value of b_base_y[0] fits in 14 bits (0..16383)
  max_env = {k: v - 1 for k, v in dims.items()}
  min_env = dict.fromkeys(dims, 0)
  if not (0 <= _eval_int_ast(b_base_y[0], min_env) and _eval_int_ast(b_base_y[0], max_env) < 16384):
    return None

  buf_map: dict[int, tuple[int, int, int]] = {}
  for bidx, (a_var, b_tup, out_lane) in raw_buf_map.items():
    buf_map[bidx] = (a_var_to_rr[a_var], b_groups[b_tup], out_lane)

  # Parse epilogue (after loop_end_line, or after Split-K's local-reduction loop!)
  ep_int_defs = dict(int_defs)
  ep_reads: dict[str, _ImgRead] = {}
  ep_float_defs: dict[str, ast.expr] = {}
  writes: list[_ImgWrite] = []
  splitk_lidx: str | None = None
  ep_start = loop_end_line + 1

  if is_splitk:
    # Find the local-reduction loop after barrier_line and harvest any outer `int aluN` defs before it
    red_start = -1
    for i in range(loop_end_line + 1, len(lines)):
      s = lines[i].strip()
      if i > barrier_line and s.startswith("for ("):
        red_start = i
        break
      m_int = re.match(r"int (alu\d+) = (.+);", s)
      if m_int:
        try:
          ep_int_defs[m_int.group(1)] = _substitute_int_vars(_parse_c_expr(m_int.group(2)), ep_int_defs)
        except ValueError:
          pass
    if red_start < 0:
      return None
    m_rl = re.match(r"\s*for \(int (Lidx\d+) = 0; \1 < (\d+); \1\+\+\) \{", lines[red_start])
    if not m_rl:
      return None
    red_cnt = int(m_rl.group(2))
    depth = 0
    red_end = -1
    for i in range(red_start, len(lines)):
      depth += lines[i].count("{") - lines[i].count("}")
      if depth == 0:
        red_end = i
        break
    if red_end < 0:
      return None
    ep_start = red_end + 1

  guard_bool: str | None = None
  for l in lines[ep_start:]:
    s = l.strip()
    if not s or s == "}":
      continue
    if is_splitk:
      m_b = re.match(r"bool (alu\d+) = \((lidx[012])==0\);", s)
      if m_b:
        guard_bool = m_b.group(1)
        splitk_lidx = m_b.group(2)
        continue
      if guard_bool is not None and s == f"if ({guard_bool}) {{":
        continue
      m_if0 = re.match(r"if \(\((lidx[012])==0\)\) \{", s)
      if m_if0:
        splitk_lidx = m_if0.group(1)
        continue
    m_int = re.match(r"int (alu\d+) = (.+);", s)
    if m_int:
      ep_int_defs[m_int.group(1)] = _substitute_int_vars(_parse_c_expr(m_int.group(2)), ep_int_defs)
      continue
    m_rd = re.match(r"float4 (val\d+) = read_imagef\((\w+), smp, \(int2\)\((.+)\)\);", s)
    if m_rd:
      var, tname, coord_s = m_rd.group(1), m_rd.group(2), m_rd.group(3)
      if tname not in tex_map:
        return None
      xy = _split_top_args(coord_s)
      if len(xy) != 2:
        return None
      ep_reads[var] = _ImgRead(
        var,
        tex_map[tname],
        _substitute_int_vars(_parse_c_expr(xy[0]), ep_int_defs),
        _substitute_int_vars(_parse_c_expr(xy[1]), ep_int_defs),
      )
      continue
    m_fl = re.match(r"float (alu\d+) = (.+);", s)
    if m_fl:
      try:
        ep_float_defs[m_fl.group(1)] = _parse_c_expr(m_fl.group(2))
      except ValueError:
        return None
      continue
    m_wr = re.match(r"write_imagef\((\w+), \(int2\)\((.+)\), \(float4\)\((.+)\)\);", s)
    if m_wr:
      if m_wr.group(1) != ibo_name:
        return None
      inner = s[len("write_imagef(") : -2]
      wargs = _split_top_args(inner)
      if len(wargs) != 3 or wargs[0] != ibo_name:
        return None
      c_s = wargs[1].strip()
      v_s = wargs[2].strip()
      if not c_s.startswith("(int2)") or not v_s.startswith("(float4)"):
        return None
      xy = _split_top_args(_strip_outer_parens(c_s[len("(int2)") :]))
      lanes = _split_top_args(_strip_outer_parens(v_s[len("(float4)") :]))
      if len(xy) != 2 or len(lanes) != 4:
        return None
      try:
        writes.append(
          _ImgWrite(
            _substitute_int_vars(_parse_c_expr(xy[0]), ep_int_defs),
            _substitute_int_vars(_parse_c_expr(xy[1]), ep_int_defs),
            (
              _parse_c_expr(lanes[0]),
              _parse_c_expr(lanes[1]),
              _parse_c_expr(lanes[2]),
              _parse_c_expr(lanes[3]),
            ),
          )
        )
      except ValueError:
        return None
      continue
    return None

  if len(writes) != u_m * n_bgroups:
    return None
  if is_splitk:
    if splitk_lidx is None or splitk_lidx not in dims or dims[splitk_lidx] != red_cnt:
      return None
    if u_m == 1:
      n_xy = 1
      for ln in ("lidx0", "lidx1", "lidx2"):
        if ln in dims and ln != splitk_lidx:
          n_xy *= dims[ln]
      if n_xy < 4 or n_xy * red_cnt < 64:
        return None

  return _GemmSpec(
    u_m=u_m,
    u_n=u_n,
    k_iters=k_iters,
    dims=dims,
    tex_a=tex_a,
    tex_b=tex_b,
    a_base_x=a_base_x,
    a_row_dx=a_row_dx,
    a_row_dy=a_row_dy,
    a_base_y=a_base_y,
    a_dk_x=a_dk_x,
    b_base_x=b_base_x,
    b_base_y=b_base_y,
    b_dk_x=b_dk_x,
    b_kk_dx=b_kk_dx,
    loops=raw_loops,
    buf_map=buf_map,
    int_defs=ep_int_defs,
    ep_reads=ep_reads,
    ep_float_defs=ep_float_defs,
    writes=writes,
    splitk_lidx=splitk_lidx,
    dot_mode=dot_mode,
    b_dk_y=b_dxs_raw[-1],
    b_kk_dy=b_kk_dy,
  )


# ---------------------------------------------------------------------------
# A6xx Code Generator (Prologue + 8x8/4x8 Inner Loop + General Float32 Epilogue)
# ---------------------------------------------------------------------------

class _A6xxAsm:
  def __init__(self) -> None:
    self.code: list[int] = []

  def emit(self, *insns: int) -> None:
    self.code.extend(insns)

  def pack(self, first: int = 0) -> None:
    """Schedules the code from `first` on, which needs nothing that still runs. Afterwards all results but (ss) and (sy) ones are there."""
    self.code[first:] = [nop(0, sy=True, ss=True), *_schedule(self.code[first:]), nop(5)]

  def add_imm(self, dst: int, src: int, imm: int, tmp: int | None = None, ss: bool = False) -> None:
    if imm == 0:
      if dst != src or ss:
        self.emit(mov_f32(dst, src, ss=ss))
      return
    if -512 <= imm <= 511:
      self.emit(add_s_imm(dst, src, imm, ss=ss))
      return
    # Split into 2 chunks if within [-1024, 1022], else mov_imm + add_s_reg
    if -1024 <= imm <= 1022:
      c1 = 511 if imm > 0 else -512
      c2 = imm - c1
      self.emit(add_s_imm(dst, src, c1, ss=ss), nop(3), add_s_imm(dst, dst, c2))
      return
    assert tmp is not None and tmp != src
    self.emit(mov_imm_s32(tmp, imm, ss=ss), nop(5), add_s_reg(dst, src, tmp))

  def eval_int(self, node: ast.expr, dst: int, id_regs: dict[str, int], temps: list[int]) -> None:
    """Evaluate an integer AST into `dst` using `temps` (conservative nops; runs only in prologue/epilogue)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
      self.emit(mov_imm_s32(dst, int(node.value)))
      return
    if isinstance(node, ast.Name):
      r = id_regs[node.id]
      if r != dst:
        self.emit(mov_f32(dst, r))
      return
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
      if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, int):
        self.emit(mov_imm_s32(dst, -int(node.operand.value)))
        return
      raise ValueError("Unsupported non-const unary minus in int expr")
    if isinstance(node, ast.BinOp):
      # Constant right-hand side fast paths
      if isinstance(node.right, ast.Constant) and isinstance(node.right.value, int):
        rv = int(node.right.value)
        self.eval_int(node.left, dst, id_regs, temps)
        self.emit(nop(5))
        if isinstance(node.op, ast.Add):
          self.add_imm(dst, dst, rv, tmp=temps[0])
          return
        if isinstance(node.op, ast.Sub):
          self.add_imm(dst, dst, -rv, tmp=temps[0])
          return
        if isinstance(node.op, ast.LShift):
          self.emit(shl_b_imm(dst, dst, rv))
          return
        if isinstance(node.op, ast.RShift):
          self.emit(shr_b_imm(dst, dst, rv))
          return
        if isinstance(node.op, ast.BitAnd) and 0 <= rv <= 1023:
          self.emit(and_b_imm(dst, dst, rv))
          return
        if isinstance(node.op, ast.BitOr) and 0 <= rv <= 1023:
          self.emit(or_b_imm(dst, dst, rv))
          return
        if isinstance(node.op, ast.Mult):
          if rv == 0:
            self.emit(mov_imm_s32(dst, 0))
            return
          if rv == 1:
            return
          if rv > 0 and (rv & (rv - 1)) == 0:
            self.emit(shl_b_imm(dst, dst, rv.bit_length() - 1))
            return
          if -512 <= rv <= 511:
            self.emit(mul_u24_imm(dst, dst, rv))
            return
          t = temps[0]
          self.emit(mov_imm_s32(t, rv), nop(5), mul_u24_reg(dst, dst, t))
          return
        if isinstance(node.op, ast.FloorDiv) and rv > 0 and (rv & (rv - 1)) == 0:
          self.emit(shr_b_imm(dst, dst, rv.bit_length() - 1))
          return
        if isinstance(node.op, ast.Mod) and rv > 0 and (rv & (rv - 1)) == 0 and rv <= 1024:
          self.emit(and_b_imm(dst, dst, rv - 1))
          return
      # General binary op (evaluate left with full `temps`, right with `temps[1:]`)
      t = temps[0]
      self.eval_int(node.left, dst, id_regs, temps)
      self.eval_int(node.right, t, id_regs, temps[1:])
      self.emit(nop(5))
      if isinstance(node.op, ast.Add):
        self.emit(add_s_reg(dst, dst, t))
      elif isinstance(node.op, ast.Mult):
        self.emit(mul_u24_reg(dst, dst, t))
      elif isinstance(node.op, ast.BitOr):
        self.emit(or_b_reg(dst, dst, t))
      else:
        raise ValueError(f"Unsupported int BinOp: {ast.dump(node)}")
      return
    raise ValueError(f"Unsupported int AST: {ast.dump(node)}")

  def eval_f32(
    self,
    node: ast.expr,
    dst: int,
    acc_regs: dict[int, int],  # buf0_idx -> full reg holding converted f32 scalar
    rd_regs: dict[str, int],  # val_name -> base scalar reg (x,y,z,w)
    fdefs: dict[str, ast.expr],
    temps: list[int],
    cse: dict[str, int] | None = None,
  ) -> None:
    """Evaluate a float32 epilogue AST into `dst` (full scalar reg) using `temps`."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
      self.emit(mov_imm_f32(dst, float(node.value)))
      return
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
      if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)):
        self.emit(mov_imm_f32(dst, -float(node.operand.value)))
        return
      t = temps[0]
      self.eval_f32(node.operand, dst, acc_regs, rd_regs, fdefs, temps[1:], cse)
      self.emit(mov_imm_f32(t, -1.0), nop(5), mul_f32(dst, dst, t))
      return
    if isinstance(node, ast.Name):
      if node.id.startswith("__buf0_"):
        r = acc_regs[int(node.id[7:])]
        if r != dst:
          self.emit(mov_f32(dst, r))
        return
      if cse is not None and node.id in cse:
        r = cse[node.id]
        if r != dst:
          self.emit(mov_f32(dst, r))
        return
      if node.id in fdefs:
        self.eval_f32(fdefs[node.id], dst, acc_regs, rd_regs, fdefs, temps, cse)
        return
      raise ValueError(f"Unknown float name: {node.id}")
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
      lane = {"x": 0, "y": 1, "z": 2, "w": 3}[node.attr]
      r = rd_regs[node.value.id] + lane
      if r != dst:
        self.emit(mov_f32(dst, r))
      return
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
      fn = node.func.id
      if fn == "exp2" and len(node.args) == 1:
        self.eval_f32(node.args[0], dst, acc_regs, rd_regs, fdefs, temps, cse)
        self.emit(nop(5), exp2_f32(dst, dst), nop(0, ss=True))
        return
      if fn == "_tern" and len(node.args) == 3:
        cond, tv, fv = node.args
        if not (isinstance(cond, ast.Compare) and len(cond.ops) == 1 and len(cond.comparators) == 1):
          raise ValueError(f"Unsupported ternary cond: {ast.dump(cond)}")
        t_c, t_a, t_b = temps[0], temps[1], temps[2]
        self.eval_f32(cond.left, t_c, acc_regs, rd_regs, fdefs, temps[3:], cse)
        self.eval_f32(cond.comparators[0], t_a, acc_regs, rd_regs, fdefs, temps[3:], cse)
        self.emit(nop(5))
        op = cond.ops[0]
        if isinstance(op, ast.Lt):
          self.emit(cmps_f_lt(t_c, t_c, t_a))
        elif isinstance(op, ast.Gt):
          self.emit(cmps_f_gt(t_c, t_c, t_a))
        else:
          raise ValueError(f"Unsupported Compare op: {ast.dump(op)}")
        self.eval_f32(tv, t_a, acc_regs, rd_regs, fdefs, temps[3:], cse)
        self.eval_f32(fv, t_b, acc_regs, rd_regs, fdefs, temps[3:], cse)
        self.emit(nop(5), sel_b32(dst, t_a, t_c, t_b))
        return
      raise ValueError(f"Unsupported float Call: {fn}")
    if isinstance(node, ast.BinOp):
      if isinstance(node.op, ast.Div) and isinstance(node.left, ast.Constant) and float(node.left.value) == 1.0:
        self.eval_f32(node.right, dst, acc_regs, rd_regs, fdefs, temps, cse)
        self.emit(nop(5), rcp_f32(dst, dst), nop(0, ss=True))
        return
      left, right = node.left, node.right
      # Sethi-Ullman ordering for commutative ops: evaluate deeper subtree first with full `temps`!
      if isinstance(node.op, (ast.Add, ast.Mult)):
        def _depth(n: ast.expr) -> int:
          if isinstance(n, (ast.Constant, ast.Attribute)):
            return 0
          if isinstance(n, ast.Name):
            if n.id.startswith("__buf0_") or (cse is not None and n.id in cse):
              return 0
            return 1 + _depth(fdefs[n.id]) if n.id in fdefs else 0
          if isinstance(n, ast.UnaryOp):
            return 1 + _depth(n.operand)
          if isinstance(n, ast.BinOp):
            return 1 + max(_depth(n.left), _depth(n.right))
          if isinstance(n, ast.Call):
            return 2 + max((_depth(a) for a in n.args), default=0)
          return 1
        if _depth(right) > _depth(left):
          left, right = right, left
      t = temps[0]
      self.eval_f32(left, dst, acc_regs, rd_regs, fdefs, temps, cse)
      self.eval_f32(right, t, acc_regs, rd_regs, fdefs, temps[1:], cse)
      self.emit(nop(5))
      if isinstance(node.op, ast.Add):
        self.emit(add_f32(dst, dst, t))
      elif isinstance(node.op, ast.Sub):
        t2 = temps[1]
        self.emit(mov_imm_f32(t2, -1.0), nop(5), mad_f32(dst, t2, t, dst))
      elif isinstance(node.op, ast.Mult):
        self.emit(mul_f32(dst, dst, t))
      elif isinstance(node.op, ast.Div):
        self.emit(rcp_f32(t, t), nop(0, ss=True), mul_f32(dst, dst, t))
      else:
        raise ValueError(f"Unsupported float BinOp: {ast.dump(node)}")
      return
    raise ValueError(f"Unsupported float AST: {ast.dump(node)}")


def _count_fdef_uses(node: ast.expr, fdefs: dict[str, ast.expr], counts: dict[str, int]) -> None:
  if isinstance(node, ast.Name) and node.id in fdefs:
    counts[node.id] = counts.get(node.id, 0) + 1
    if counts[node.id] == 1:
      _count_fdef_uses(fdefs[node.id], fdefs, counts)
  else:
    for ch in ast.iter_child_nodes(node):
      if isinstance(ch, ast.expr):
        _count_fdef_uses(ch, fdefs, counts)


def _fdef_topo_order(root: ast.expr, fdefs: dict[str, ast.expr]) -> list[str]:
  order: list[str] = []
  visited: set[str] = set()

  def dfs(n: ast.expr) -> None:
    if isinstance(n, ast.Name) and n.id in fdefs:
      if n.id not in visited:
        visited.add(n.id)
        dfs(fdefs[n.id])
        order.append(n.id)
    else:
      for ch in ast.iter_child_nodes(n):
        if isinstance(ch, ast.expr):
          dfs(ch)

  dfs(root)
  return order


def _collect_refs(node: ast.expr, fdefs: dict[str, ast.expr], bufs: set[int], reads: set[str]) -> None:
  if isinstance(node, ast.Name):
    if node.id.startswith("__buf0_"):
      bufs.add(int(node.id[7:]))
    elif node.id in fdefs:
      _collect_refs(fdefs[node.id], fdefs, bufs, reads)
  elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
    reads.add(node.value.id)
  else:
    for ch in ast.iter_child_nodes(node):
      if isinstance(ch, ast.expr):
        _collect_refs(ch, fdefs, bufs, reads)


# ---------------------------------------------------------------------------
# List scheduler for straight-line code, which fills delay slots and places the (ss) and (sy) flags
# ---------------------------------------------------------------------------

_SY, _SS = 1 << 60, 1 << 44


def _regs_of(x: int) -> tuple[list[tuple[int, ...]], list[list[tuple[int, ...]]], bool, int] | None:
  """`(writes, reads, the written registers are full, cycles)` of an instruction, in half registers.

  Writes are listed per cycle, and reads per operand and cycle. None for one that must stay where it is.
  """
  cat, hi = x >> 61, x >> 32
  dst = hi & 0xFF
  if dst >= 0xF0 and cat != 6:
    return None

  def regs(r: int, full: bool, n: int = 1) -> tuple[int, ...]:
    return tuple(range(2 * r, 2 * (r + n)) if full else range(r, r + n))

  def operand(r: int, full: bool, step: bool, rpt: int) -> list[tuple[int, ...]]:
    return [regs(r + step * i, full) for i in range(rpt + 1)]

  rpt = hi >> 8 & 3
  if cat == 1:
    if hi & 0xA00000:
      return None
    dst_full, src_full = (t & 1 == 1 and t < 6 for t in (hi >> 14 & 7, hi >> 18 & 7))
    reads = [] if hi >> 22 & 1 else [operand(x & 0xFF, src_full, bool(hi >> 11 & 1), rpt)]
    return [regs(dst + i, dst_full) for i in range(rpt + 1)], reads, dst_full, rpt + 1
  if cat == 2:
    full, reads = bool(hi >> 20 & 1), []
    if hi >> 21 & 0x3F not in (0x00, 0x03, 0x05, 0x11, 0x15, 0x1C, 0x1D, 0x30, 0x36, 0x37):
      return None
    for src, step in ((x & 0xFFFF, hi >> 11 & 1), (x >> 16 & 0xFFFF, hi >> 19 & 1)):
      reads.append([] if src & 0x3000 else operand(src & 0xFF, full, bool(step), rpt))
    return [regs(dst + i, full) for i in range(rpt + 1)], reads, full, rpt + 1
  if cat == 3:
    full, reads = bool(hi >> 23 & 1), []
    for src, step in ((x & 0x1FFF, hi >> 11 & 1), (hi >> 15 & 0xFF, x >> 15 & 1), (x >> 16 & 0x1FFF, x >> 29 & 1)):
      if src & 0x0C00:
        return None
      reads.append([] if src & 0x1000 else operand(src & 0xFF, full, bool(step), rpt))
    return [regs(dst + i, full) for i in range(rpt + 1)], reads, full, rpt + 1
  if cat == 4:
    return [regs(dst, True)], [[regs(x & 0xFF, True)]], True, 1
  if cat == 5 and hi & 0xFFFF0F00 == 0xA0000F00 and x & 1:  # isam
    full = bool(hi >> 12 & 1)
    return [regs(dst, full, 4)], [[regs(x >> 1 & 0xFF, True, 2)]], full, 1
  if hi & 0xFFFFFF00 == 0xC0460000:  # ldl.u32
    return [regs(dst, True, x >> 24 & 7)], [[regs(x >> 14 & 0xFF, True)]], True, 1
  if hi & 0xFFFBFF00 == 0xC0220000:  # stib, which only reads
    return [], [[regs(dst, True, 4)], [regs(x >> 24 & 0xFF, True, 2)]], True, 1
  return None


def _schedule(code: list[int]) -> list[int]:
  """`code` without branches, in an order that waits less. Every instruction still works on the same values."""
  ops = [x & ~(_SS if x >> 61 != 5 else 0) & ~_SY for x in code if not (x >> 61 == 0 and x >> 52 & 0xFF == 0)]
  info = [i for x in ops if (i := _regs_of(x)) is not None]
  if len(info) < len(ops):
    return code
  cats = [x >> 61 for x in ops]
  n = len(ops)
  # (op that comes first, least cycles between the two starts, wait for (ss) or (sy) as well)
  preds: list[dict[int, tuple[int, int]]] = [{} for _ in range(n)]
  succs: list[list[int]] = [[] for _ in range(n)]
  last_write: dict[int, tuple[int, int]] = {}
  last_reads: dict[int, list[int]] = {}

  def edge(a: int, b: int, hard: int, sync: int) -> None:
    if a != b:
      old = preds[b].get(a, (-99, 0))
      preds[b][a] = (max(old[0], hard), old[1] | sync)
      if b not in succs[a]:
        succs[a].append(b)

  for i in range(n):
    writes, reads = info[i][:2]
    for k, operand in enumerate(reads):
      for t, units in enumerate(operand):
        for u in units:
          if u in last_write:
            a, ta = last_write[u]
            if cats[a] >= 4:
              edge(a, i, 1, _SY if cats[a] == 5 else _SS)
            else:
              # Mesa's ir3_delayslots
              wait = 6 if cats[i] >= 4 else 1 if cats[i] == 3 and k == 2 and ops[i] >> 55 & 0xF < 8 else 3
              half = cats[i] not in (4, 5, 6) and len(units) == 1
              edge(a, i, ta + wait + (3 if half == info[a][2] else 0) + 1 - t, 0)
    for t, units in enumerate(writes):
      for u in units:
        if u in last_write:
          a, ta = last_write[u]
          edge(a, i, max(1, ta + 1 - t), 0 if cats[a] < 4 else _SY if cats[a] == 5 else _SS)
        for a in last_reads.get(u, []):
          edge(a, i, 1, _SS if cats[a] >= 4 else 0)
    for operand in reads:
      for units in operand:
        for u in units:
          last_reads.setdefault(u, []).append(i)
    for t, units in enumerate(writes):
      for u in units:
        last_write[u] = (i, t)
        last_reads[u] = []

  # longest way to the end, with a guess for what (ss) and (sy) wait for
  soft = {_SS: 12, _SY: 40, 0: 0, _SS | _SY: 40}
  dur = [x[3] for x in info]
  rank = [0] * n
  for i in reversed(range(n)):
    rank[i] = max([dur[i]] + [max(preds[j][i][0], soft[preds[j][i][1]]) + rank[j] for j in succs[i]])

  out: list[int] = []
  start: dict[int, int] = {}
  left = [len(p) for p in preds]
  ready = [i for i in range(n) if not left[i]]
  unsynced: dict[int, set[int]] = {_SS: set(), _SY: set()}
  now = 0
  while ready:
    # the one that can start first, and of those the one with the longest way to go
    best = None
    for j in ready:
      hard = max([now] + [start[a] + d for a, (d, _) in preds[j].items()])
      late = max([hard] + [start[a] + soft[s] for a, (_, s) in preds[j].items() if a in unsynced[_SS] or a in unsynced[_SY]])
      if best is None or (late, -rank[j], j) < best[:3]:
        best = (late, -rank[j], j, hard)
    assert best is not None
    _, _, i, begin = best
    sync = 0
    for a, (_, s) in preds[i].items():
      for f in (_SS, _SY):
        if s & f and a in unsynced[f]:
          sync |= f
    for f in (_SS, _SY):
      if sync & f:
        unsynced[f].clear()
    while now < begin:
      out.append(nop(min(begin - now, 6) - 1))
      now = min(begin, now + 6)
    if sync and cats[i] >= 5:
      out.append(nop(0) | sync)
      now += 1
      sync = 0
    out.append(ops[i] | sync)
    start[i] = now
    now += dur[i]
    if cats[i] >= 4:
      unsynced[_SS].add(i)
    if cats[i] == 5:
      unsynced[_SY].add(i)
    ready.remove(i)
    for j in succs[i]:
      left[j] -= 1
      if not left[j]:
        ready.append(j)
  return out


# ---------------------------------------------------------------------------
# Symmetric 4-lane (vec4) epilogue DAG matcher & (rpt3) codegen
# ---------------------------------------------------------------------------

class _VNode:
  __slots__ = ("args", "op", "uid")

  def __init__(self, op: str, args: tuple[Any, ...], uid: int) -> None:
    self.op = op
    self.args = args
    self.uid = uid


def _match_vec4_write(
  lanes: tuple[ast.expr, ast.expr, ast.expr, ast.expr],
  fdefs: dict[str, ast.expr],
  buf_map: dict[int, tuple[int, int, int]],
) -> tuple[_VNode, tuple[int, int]] | None:
  """Match 4 structurally identical lane ASTs into a single vec4 DAG + `(rr, hn)` acc identity."""
  memo: dict[tuple[int, int, int, int], _VNode] = {}
  acc_id: list[tuple[int, int] | None] = [None]
  next_uid = [0]

  def mk(op: str, *args: Any) -> _VNode:
    u = next_uid[0]
    next_uid[0] = u + 1
    return _VNode(op, args, u)

  def _resolve(n: ast.expr) -> ast.expr:
    while isinstance(n, ast.Name) and n.id in fdefs:
      n = fdefs[n.id]
    return n

  def _const_val(n: ast.expr) -> float | None:
    if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
      return float(n.value)
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
      v = _const_val(n.operand)
      return -v if v is not None else None
    return None

  def walk(n0: ast.expr, n1: ast.expr, n2: ast.expr, n3: ast.expr) -> _VNode | None:
    key = (id(n0), id(n1), id(n2), id(n3))
    if key in memo:
      return memo[key]

    # Expand fdefs if all 4 are Names in fdefs
    if all(isinstance(n, ast.Name) and n.id in fdefs for n in (n0, n1, n2, n3)):
      res = walk(fdefs[n0.id], fdefs[n1.id], fdefs[n2.id], fdefs[n3.id])  # type: ignore[union-attr]
      if res is not None:
        memo[key] = res
      return res

    r0, r1, r2, r3 = _resolve(n0), _resolve(n1), _resolve(n2), _resolve(n3)
    # 1) Same float constant across all 4 lanes
    c0 = _const_val(r0)
    if c0 is not None:
      c1, c2, c3 = _const_val(r1), _const_val(r2), _const_val(r3)
      if c1 == c0 and c2 == c0 and c3 == c0:
        v = mk("const", c0)
        memo[key] = v
        return v
      return None

    # 2) Accumulator vec4 (__buf0_* mapping to same (rr, hn) with lanes 0,1,2,3)
    if all(isinstance(r, ast.Name) and r.id.startswith("__buf0_") for r in (r0, r1, r2, r3)):
      infos = [buf_map[int(r.id[7:])] for r in (r0, r1, r2, r3)]  # type: ignore[union-attr]
      if len({(rr, hn) for rr, hn, _ in infos}) == 1 and [ln for _, _, ln in infos] == [0, 1, 2, 3]:
        aid = (infos[0][0], infos[0][1])
        if acc_id[0] is None:
          acc_id[0] = aid
        elif acc_id[0] != aid:
          return None
        v = mk("acc")
        memo[key] = v
        return v
      return None

    # 3) Image read vec4: normal (rname.x, rname.y, rname.z, rname.w)
    #    OR transposed gather (r0.k, r1.k, r2.k, r3.k) across 4 reads at the same lane k (e.g. FastViT fc2 residual!)
    if all(isinstance(r, ast.Attribute) and isinstance(r.value, ast.Name) for r in (r0, r1, r2, r3)):
      names = [r.value.id for r in (r0, r1, r2, r3)]  # type: ignore[union-attr]
      attrs = [r.attr for r in (r0, r1, r2, r3)]  # type: ignore[union-attr]
      if len(set(names)) == 1 and attrs == ["x", "y", "z", "w"]:
        v = mk("rd", names[0])
        memo[key] = v
        return v
      if len(set(attrs)) == 1 and attrs[0] in ("x", "y", "z", "w"):
        v = mk("rd_gather", tuple(names), {"x": 0, "y": 1, "z": 2, "w": 3}[attrs[0]])
        memo[key] = v
        return v
      return None

    # 4) Unary minus
    if all(isinstance(r, ast.UnaryOp) and isinstance(r.op, ast.USub) for r in (r0, r1, r2, r3)):
      ch = walk(r0.operand, r1.operand, r2.operand, r3.operand)  # type: ignore[union-attr]
      if ch is None:
        return None
      v = mk("neg", ch)
      memo[key] = v
      return v

    # 5) Calls: exp2 / _tern
    if all(isinstance(r, ast.Call) and isinstance(r.func, ast.Name) for r in (r0, r1, r2, r3)):
      fns = [r.func.id for r in (r0, r1, r2, r3)]  # type: ignore[union-attr]
      if len(set(fns)) != 1:
        return None
      fn = fns[0]
      if fn == "exp2" and all(len(r.args) == 1 for r in (r0, r1, r2, r3)):  # type: ignore[union-attr]
        ch = walk(r0.args[0], r1.args[0], r2.args[0], r3.args[0])  # type: ignore[union-attr]
        if ch is None:
          return None
        v = mk("exp2", ch)
        memo[key] = v
        return v
      if fn == "_tern" and all(len(r.args) == 3 for r in (r0, r1, r2, r3)):  # type: ignore[union-attr]
        cs = [r.args[0] for r in (r0, r1, r2, r3)]  # type: ignore[union-attr]
        if not all(isinstance(c, ast.Compare) and len(c.ops) == 1 and len(c.comparators) == 1 for c in cs):
          return None
        ops = [type(c.ops[0]) for c in cs]  # type: ignore[union-attr]
        if len(set(ops)) != 1 or ops[0] not in (ast.Lt, ast.Gt):
          return None
        cl = walk(*(c.left for c in cs))  # type: ignore[union-attr]
        cr = walk(*(c.comparators[0] for c in cs))  # type: ignore[union-attr]
        tv = walk(*(r.args[1] for r in (r0, r1, r2, r3)))  # type: ignore[union-attr]
        fv = walk(*(r.args[2] for r in (r0, r1, r2, r3)))  # type: ignore[union-attr]
        if cl is None or cr is None or tv is None or fv is None:
          return None
        v = mk("tern", "lt" if ops[0] is ast.Lt else "gt", cl, cr, tv, fv)
        memo[key] = v
        return v
      return None

    # 6) Binary ops
    if all(isinstance(r, ast.BinOp) for r in (r0, r1, r2, r3)):
      ops = [type(r.op) for r in (r0, r1, r2, r3)]  # type: ignore[union-attr]
      if len(set(ops)) != 1:
        return None
      op_t = ops[0]
      if op_t not in (ast.Add, ast.Sub, ast.Mult, ast.Div):
        return None
      lv = walk(*(r.left for r in (r0, r1, r2, r3)))  # type: ignore[union-attr]
      rv = walk(*(r.right for r in (r0, r1, r2, r3)))  # type: ignore[union-attr]
      if lv is None or rv is None:
        return None
      if op_t is ast.Div and lv.op == "const" and lv.args[0] == 1.0:
        v = mk("rcp", rv)
      else:
        op_s = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.Div: "div"}[op_t]
        v = mk("bin", op_s, lv, rv)
      memo[key] = v
      return v

    return None

  root = walk(*lanes)
  if root is None or acc_id[0] is None:
    return None
  return root, acc_id[0]


def _collect_vnode_reads(root: _VNode) -> tuple[set[str], list[tuple[tuple[str, ...], int]]]:
  """Return `(normal_read_names, list_of_(names_tuple, lane_idx)_gathers)` used in a vec4 DAG."""
  normal: set[str] = set()
  gathers: list[tuple[tuple[str, ...], int]] = []
  seen: set[int] = set()
  seen_g: set[tuple[tuple[str, ...], int]] = set()

  def dfs(n: _VNode) -> None:
    if n.uid in seen:
      return
    seen.add(n.uid)
    if n.op == "rd":
      normal.add(n.args[0])
    elif n.op == "rd_gather":
      gk = (n.args[0], n.args[1])
      if gk not in seen_g:
        seen_g.add(gk)
        gathers.append(gk)
    elif n.op in ("neg", "exp2", "rcp"):
      dfs(n.args[0])
    elif n.op == "bin":
      dfs(n.args[1])
      dfs(n.args[2])
    elif n.op == "tern":
      for ch in n.args[1:]:
        dfs(ch)

  dfs(root)
  return normal, gathers


def _of_lanes(insn: int, lanes: int) -> int:
  """A (rpt3) instruction for fewer lanes"""
  insn ^= (4 - lanes) << 40
  # without a (rpt), the bits for (r) are a (nop)
  return insn & ~{1: 1 << 43, 2: 1 << 43 | 1 << 51, 3: 1 << 43 | 1 << 29 | 1 << 15}[insn >> 61] if lanes == 1 else insn


def _emit_vec4_dag(
  asm: _A6xxAsm,
  root: _VNode,
  out_r: int,
  acc_r: int,
  rd_vregs: dict[Any, int],
  free_vregs: list[int],
  preserve_vregs: set[int],
  lanes: int = 4,
  first: Callable[[int], int] = lambda v: R(v, 0),
  consts: tuple[int, int] = (R(0, 2), R(1, 3)),
) -> bool:
  """Compile a symmetric vec4 DAG into `first(out_r)` using `(rpt3)` vector ALU + fused FMA + pipelined scalar consts.

  Uses scalar scratch regs `R(0, 2)` and `R(1, 3)` (alternating S0/S1 with 1-step lookahead -> zero nop(3) stalls!).
  Returns True on success, False if register pressure exceeds available vec4 regs (caller falls back cleanly).
  With `lanes` 1 or 2, the "vec4 regs" are numbers that `first` knows the first register of.
  """
  S0, S1 = consts

  def _children(n: _VNode) -> list[_VNode]:
    if n.op in ("const", "acc", "rd", "rd_gather"):
      return []
    if n.op in ("neg", "exp2", "rcp"):
      return [n.args[0]]
    if n.op == "bin":
      return [n.args[1], n.args[2]]
    if n.op == "tern":
      return [n.args[1], n.args[2], n.args[3], n.args[4]]
    return []

  # Count node uses so single-use `mul` children of `add`/`sub` can fuse cleanly into `mad_f32_vec4`!
  use_cnt: dict[int, int] = {}
  visited_u: set[int] = set()

  def count_uses(n: _VNode) -> None:
    for ch in _children(n):
      if ch.op != "const":
        use_cnt[ch.uid] = use_cnt.get(ch.uid, 0) + 1
    if n.uid in visited_u:
      return
    visited_u.add(n.uid)
    for ch in _children(n):
      if ch.op != "const":
        count_uses(ch)

  count_uses(root)

  # Identify fusable FMA nodes: `add(mul(a, b), c)` or `add(c, mul(a, b))` when `mul` has use_cnt == 1
  fma_map: dict[int, tuple[_VNode, _VNode, _VNode]] = {}  # add_uid -> (a, b, c)
  fused_muls: set[int] = set()

  def find_fmas(n: _VNode, seen_f: set[int]) -> None:
    if n.uid in seen_f:
      return
    seen_f.add(n.uid)
    if n.op == "bin" and n.args[0] == "add":
      lv, rv = n.args[1], n.args[2]
      for m, c in ((lv, rv), (rv, lv)):
        if m.op == "bin" and m.args[0] == "mul" and use_cnt.get(m.uid, 0) == 1:
          ma, mb = m.args[1], m.args[2]
          # mad_f32_vec4 needs at most 1 scalar const per operand slot (ok if >=1 operand is vec)
          if not (ma.op == "const" and mb.op == "const"):
            # Order so any const in (ma, mb) goes to s0 (ma) or s1 (mb); avoid 2 scalar regs if c is also const
            n_consts = int(ma.op == "const") + int(mb.op == "const") + int(c.op == "const")
            if n_consts <= 2:
              fma_map[n.uid] = (ma, mb, c)
              fused_muls.add(m.uid)
              break
    for ch in _children(n):
      if ch.op != "const":
        find_fmas(ch, seen_f)

  find_fmas(root, set())

  def _eff_children(n: _VNode) -> list[_VNode]:
    if n.uid in fma_map:
      return [x for x in fma_map[n.uid] if x.op != "const"]
    return [x for x in _children(n) if x.op != "const"]

  # Topologically order non-const, non-fused nodes
  order: list[_VNode] = []
  seen: set[int] = set()

  def dfs(n: _VNode) -> None:
    if n.uid in seen or n.op == "const":
      return
    seen.add(n.uid)
    for ch in _eff_children(n):
      dfs(ch)
    order.append(n)

  dfs(root)

  # Group independent SFU nodes (e.g. `rcp` and `exp2` in erf-GELU) adjacent in `order` when possible
  # so both share ONE single `nop(0, ss=True)` barrier!
  sfu_idxs = [i for i, n in enumerate(order) if n.op in ("rcp", "exp2")]
  if len(sfu_idxs) == 2:
    i0, i1 = sfu_idxs
    n0, n1 = order[i0], order[i1]
    # Check if n1 does not depend on anything between i0 and i1 (only needs nodes < i0)
    def _deps(n: _VNode, out_s: set[int]) -> None:
      for ch in _eff_children(n):
        if ch.uid not in out_s:
          out_s.add(ch.uid)
          _deps(ch, out_s)
    d1: set[int] = set()
    _deps(n1, d1)
    if n0.uid not in d1:
      # Move n1's intermediate prerequisites before i0 if they don't depend on n0!
      movers = [order[j] for j in range(i0 + 1, i1 + 1) if order[j].uid in d1 or j == i1]
      if all(n0.uid not in (lambda m: (s := set(), _deps(m, s), s)[2])(mv) for mv in movers):
        mover_uids = {mv.uid for mv in movers}
        new_order = list(order[:i0]) + [mv for mv in movers if mv.uid != n1.uid] + [n0, n1]
        new_order.extend(n for n in order[i0 + 1 :] if n.uid not in mover_uids)
        order = new_order

  # Compute exact last step index where each node's value is consumed
  last_use: dict[int, int] = {}
  for step, n in enumerate(order):
    for ch in _eff_children(n):
      last_use[ch.uid] = step
  last_use[root.uid] = len(order)

  # Assign vec4 registers dynamically with dead-reg recycling!
  val_reg: dict[int, int] = {}
  avail: list[int] = list(free_vregs)
  in_use: dict[int, int] = {}

  for n in order:
    if n.op == "acc":
      val_reg[n.uid] = acc_r
      in_use[acc_r] = n.uid
    elif n.op == "rd":
      vr = rd_vregs[n.args[0]]
      val_reg[n.uid] = vr
      in_use[vr] = n.uid
    elif n.op == "rd_gather":
      vr = rd_vregs[(n.args[0], n.args[1])]
      val_reg[n.uid] = vr
      in_use[vr] = n.uid

  buf = _A6xxAsm()
  cyc = [0]
  # Track exact write cycle & producer category per vec4 reg (`v_wcyc`/`v_wcat`) and scalar const reg (`s_wcyc`):
  # Adreno 630 RAW latencies (Mesa ir3): cat2->cat2 = 3 cyc; cross-cat (cat1/cat2<->cat3, *->cat4 SFU) = 6 cyc!
  v_wcyc: dict[int, int] = {}
  v_wcat: dict[int, str] = {}
  s_val: dict[int, float | None] = {S0: None, S1: None}
  s_wcyc: dict[int, int] = {S0: -100, S1: -100}

  def _emit_alu(insn: int, dst_v: int, cat: str) -> None:
    v_wcyc[dst_v] = cyc[0]
    v_wcat[dst_v] = cat
    buf.emit(_of_lanes(insn, lanes))
    cyc[0] += lanes

  def _pad_to(min_cyc: int) -> None:
    need = min_cyc - cyc[0]
    if need > 0:
      buf.emit(nop(need - 1))
      cyc[0] += need

  def _load_const(val: float, avoid: int | None = None) -> int:
    # Already resident in S0 or S1?
    for sr in (S0, S1):
      if sr != avoid and s_val[sr] == val:
        return sr
    # Pick register that is NOT `avoid` and oldest written
    cands = [sr for sr in (S0, S1) if sr != avoid]
    sr = min(cands, key=lambda r: s_wcyc[r])
    buf.emit(mov_imm_f32(sr, val))
    s_val[sr] = val
    s_wcyc[sr] = cyc[0]
    cyc[0] += 1
    return sr

  def _ensure_ready(use_cat: str, vregs: list[int], sregs: list[int]) -> None:
    need = 0
    # Mesa's ir3_delayslots: 3 slots between two ALU ops (cat1, cat2 and cat3 alike), 6 before an SFU op
    lat = 7 if use_cat == "cat4" else 4
    for vr in vregs:
      if v_wcat.get(vr, "ready") not in ("ready", "sfu"):
        need = max(need, v_wcyc[vr] + lat)
    for sr in sregs:
      need = max(need, s_wcyc[sr] + lat)
    _pad_to(need)

  def _peek_next_const(step: int) -> float | None:
    if step + 1 >= len(order):
      return None
    nn = order[step + 1]
    if nn.uid in fma_map:
      for x in fma_map[nn.uid]:
        if x.op == "const":
          return x.args[0]
      return None
    if nn.op == "neg":
      return -1.0
    if nn.op == "bin":
      op_s, lv, rv = nn.args
      if op_s in ("add", "mul"):
        if lv.op == "const":
          return lv.args[0]
        if rv.op == "const":
          return rv.args[0]
      elif op_s == "sub":
        if rv.op == "const":
          return -rv.args[0]
        return -1.0
      elif op_s == "div" and rv.op == "const":
        return 1.0 / rv.args[0]
    elif nn.op == "tern":
      _, cl, cr, _tv, _fv = nn.args
      if cl.op == "const":
        return cl.args[0]
      if cr.op == "const":
        return cr.args[0]
    return None

  def _preload_next(step: int, busy: set[int]) -> None:
    nv = _peek_next_const(step)
    if nv is None or nv in (s_val[S0], s_val[S1]):
      return
    for sr in (S0, S1):
      if sr not in busy:
        buf.emit(mov_imm_f32(sr, nv))
        s_val[sr] = nv
        s_wcyc[sr] = cyc[0]
        cyc[0] += 1
        return

  def _recycle_dead(step: int) -> None:
    for uid, lu in list(last_use.items()):
      if lu < step and uid in val_reg:
        vr = val_reg[uid]
        if in_use.get(vr) == uid and vr not in preserve_vregs:
          del in_use[vr]
          if vr not in avail:
            avail.append(vr)

  def _alloc(step: int, is_root: bool, prefer_dead_of: list[_VNode]) -> int | None:
    if is_root:
      if out_r in avail:
        avail.remove(out_r)
      return out_r
    for ch in prefer_dead_of:
      if ch.op != "const" and last_use.get(ch.uid, -1) <= step and ch.uid in val_reg:
        vr = val_reg[ch.uid]
        if vr not in preserve_vregs and vr != out_r:
          return vr
    _recycle_dead(step)
    for vr in avail:
      if vr != out_r:
        avail.remove(vr)
        return vr
    if avail:
      return avail.pop(0)
    return None

  def _const_to_vec(dst_v: int, val: float) -> None:
    sr = _load_const(val)
    _ensure_ready("cat1", [], [sr])
    _emit_alu(mov_f32_vec4(first(dst_v), sr, broadcast=True), dst_v, "cat1")

  step = 0
  while step < len(order):
    n = order[step]
    is_root = n.uid == root.uid
    if n.op in ("acc", "rd", "rd_gather"):
      if is_root:
        src_v = val_reg[n.uid]
        if src_v != out_r:
          _ensure_ready("cat1", [src_v], [])
          _emit_alu(mov_f32_vec4(first(out_r), first(src_v), broadcast=False), out_r, "cat1")
      step += 1
      continue

    if n.uid in fma_map:
      ma, mb, mc = fma_map[n.uid]
      dst_v = _alloc(step, is_root, [ma, mb, mc])
      if dst_v is None:
        return False
      busy_s: set[int] = set()
      used_s: list[int] = []
      src_vs: list[int] = []
      def _op_arg(
        x: _VNode, _busy: set[int] = busy_s, _used: list[int] = used_s, _svs: list[int] = src_vs
      ) -> tuple[int, bool]:
        if x.op == "const":
          avoid = next(iter(_busy)) if len(_busy) == 1 else None
          sr = _load_const(x.args[0], avoid=avoid)
          _busy.add(sr)
          _used.append(sr)
          return sr, False
        vr = val_reg[x.uid]
        _svs.append(vr)
        return first(vr), True
      a_r, a_v = _op_arg(ma)
      b_r, b_v = _op_arg(mb)
      c_r, c_v = _op_arg(mc)
      _preload_next(step, busy_s)
      _ensure_ready("cat3", src_vs, used_s)
      _emit_alu(mad_f32_vec4(first(dst_v), a_r, b_r, c_r, s0_vec=a_v, s1_vec=b_v, s2_vec=c_v), dst_v, "cat3")
      val_reg[n.uid] = dst_v
      in_use[dst_v] = n.uid

    elif n.op == "neg":
      ch = n.args[0]
      src_v = val_reg[ch.uid]
      dst_v = _alloc(step, is_root, [ch])
      if dst_v is None:
        return False
      sr = _load_const(-1.0)
      _preload_next(step, {sr})
      _ensure_ready("cat2", [src_v], [sr])
      _emit_alu(mul_f32_vec4(first(dst_v), first(src_v), sr, s1_vec=False), dst_v, "cat2")
      val_reg[n.uid] = dst_v
      in_use[dst_v] = n.uid

    elif n.op in ("exp2", "rcp"):
      # Check if next step is ALSO an independent SFU op so both share ONE single `nop(0, ss=True)`!
      ch0 = n.args[0]
      src0_v = val_reg[ch0.uid]
      dst0_v = _alloc(step, is_root, [ch0])
      if dst0_v is None:
        return False
      paired = False
      if step + 1 < len(order) and order[step + 1].op in ("exp2", "rcp"):
        n1 = order[step + 1]
        ch1 = n1.args[0]
        if ch1.uid != n.uid and ch1.uid in val_reg:
          src1_v = val_reg[ch1.uid]
          val_reg[n.uid] = dst0_v
          in_use[dst0_v] = n.uid
          dst1_v = _alloc(step + 1, n1.uid == root.uid, [ch1])
          if dst1_v is not None and dst1_v != dst0_v and dst1_v != src0_v:
            _preload_next(step + 1, set())
            _ensure_ready("cat4", [src0_v, src1_v], [])
            fn0 = exp2_f32 if n.op == "exp2" else rcp_f32
            fn1 = exp2_f32 if n1.op == "exp2" else rcp_f32
            for lane in range(lanes):
              buf.emit(fn0(first(dst0_v) + lane, first(src0_v) + lane))
            for lane in range(lanes):
              buf.emit(fn1(first(dst1_v) + lane, first(src1_v) + lane))
            buf.emit(nop(0, ss=True))
            cyc[0] += 2 * lanes + 1
            v_wcat[dst0_v] = "sfu"
            v_wcat[dst1_v] = "sfu"
            val_reg[n1.uid] = dst1_v
            in_use[dst1_v] = n1.uid
            _recycle_dead(step + 2)
            step += 2
            paired = True
      if paired:
        continue
      _preload_next(step, set())
      _ensure_ready("cat4", [src0_v], [])
      fn0 = exp2_f32 if n.op == "exp2" else rcp_f32
      for lane in range(lanes):
        buf.emit(fn0(first(dst0_v) + lane, first(src0_v) + lane))
      buf.emit(nop(0, ss=True))
      cyc[0] += lanes + 1
      v_wcat[dst0_v] = "sfu"
      val_reg[n.uid] = dst0_v
      in_use[dst0_v] = n.uid

    elif n.op == "bin":
      op_s, lv, rv = n.args
      dst_v = _alloc(step, is_root, [lv, rv])
      if dst_v is None:
        return False
      if op_s in ("add", "mul"):
        if lv.op == "const" and rv.op != "const":
          lv, rv = rv, lv
        if rv.op == "const":
          src_v = val_reg[lv.uid]
          sr = _load_const(rv.args[0])
          _preload_next(step, {sr})
          _ensure_ready("cat2", [src_v], [sr])
          op_fn = add_f32_vec4 if op_s == "add" else mul_f32_vec4
          _emit_alu(op_fn(first(dst_v), first(src_v), sr, s1_vec=False), dst_v, "cat2")
        else:
          lv_v, rv_v = val_reg[lv.uid], val_reg[rv.uid]
          _preload_next(step, set())
          _ensure_ready("cat2", [lv_v, rv_v], [])
          op_fn = add_f32_vec4 if op_s == "add" else mul_f32_vec4
          _emit_alu(op_fn(first(dst_v), first(lv_v), first(rv_v), s1_vec=True), dst_v, "cat2")
      elif op_s == "sub":
        if rv.op == "const":
          src_v = val_reg[lv.uid]
          sr = _load_const(-rv.args[0])
          _preload_next(step, {sr})
          _ensure_ready("cat2", [src_v], [sr])
          _emit_alu(add_f32_vec4(first(dst_v), first(src_v), sr, s1_vec=False), dst_v, "cat2")
        elif lv.op == "const":
          src_v = val_reg[rv.uid]
          sr0 = _load_const(-1.0)
          sr1 = _load_const(lv.args[0], avoid=sr0)
          _ensure_ready("cat3", [src_v], [sr0, sr1])
          _emit_alu(mad_f32_vec4(first(dst_v), sr0, first(src_v), sr1, s0_vec=False, s1_vec=True, s2_vec=False), dst_v, "cat3")
        else:
          lv_v, rv_v = val_reg[lv.uid], val_reg[rv.uid]
          sr = _load_const(-1.0)
          _preload_next(step, {sr})
          _ensure_ready("cat3", [lv_v, rv_v], [sr])
          _emit_alu(
            mad_f32_vec4(first(dst_v), sr, first(rv_v), first(lv_v), s0_vec=False, s1_vec=True, s2_vec=True), dst_v, "cat3"
          )
      elif op_s == "div":
        if rv.op == "const":
          src_v = val_reg[lv.uid]
          sr = _load_const(1.0 / rv.args[0])
          _preload_next(step, {sr})
          _ensure_ready("cat2", [src_v], [sr])
          _emit_alu(mul_f32_vec4(first(dst_v), first(src_v), sr, s1_vec=False), dst_v, "cat2")
        else:
          lv_v = val_reg[lv.uid] if lv.op != "const" else -1
          rv_v = val_reg[rv.uid]
          if dst_v == lv_v:
            return False
          _ensure_ready("cat4", [rv_v], [])
          for lane in range(lanes):
            buf.emit(rcp_f32(first(dst_v) + lane, first(rv_v) + lane))
          buf.emit(nop(0, ss=True))
          cyc[0] += lanes + 1
          v_wcat[dst_v] = "sfu"
          if lv.op == "const":
            sr = _load_const(lv.args[0])
            _ensure_ready("cat2", [dst_v], [sr])
            _emit_alu(mul_f32_vec4(first(dst_v), first(dst_v), sr, s1_vec=False), dst_v, "cat2")
          else:
            _ensure_ready("cat2", [lv_v, dst_v], [])
            _emit_alu(mul_f32_vec4(first(dst_v), first(lv_v), first(dst_v), s1_vec=True), dst_v, "cat2")
      val_reg[n.uid] = dst_v
      in_use[dst_v] = n.uid

    elif n.op == "tern":
      cmp_op, cl, cr, tv, fv = n.args
      dst_v = _alloc(step, is_root, [cl, cr, tv, fv])
      if dst_v is None:
        return False
      if (tv.op != "const" and val_reg[tv.uid] == dst_v) or (fv.op != "const" and val_reg[fv.uid] == dst_v):
        return False
      cmp_fn = cmps_f_lt_vec4 if cmp_op == "lt" else cmps_f_gt_vec4
      if cl.op == "const":
        cmp_fn = cmps_f_gt_vec4 if cmp_op == "lt" else cmps_f_lt_vec4
        cl, cr = cr, cl
      if cr.op == "const":
        sr_c = _load_const(cr.args[0])
        if tv.op == "const":
          _load_const(tv.args[0], avoid=sr_c)
        _ensure_ready("cat2", [val_reg[cl.uid]], [sr_c])
        _emit_alu(cmp_fn(first(dst_v), first(val_reg[cl.uid]), sr_c, s1_vec=False), dst_v, "cat2")
      else:
        if tv.op == "const":
          _load_const(tv.args[0])
        _ensure_ready("cat2", [val_reg[cl.uid], val_reg[cr.uid]], [])
        _emit_alu(cmp_fn(first(dst_v), first(val_reg[cl.uid]), first(val_reg[cr.uid]), s1_vec=True), dst_v, "cat2")
      if tv.op == "const" and fv.op == "const":
        sr0 = _load_const(tv.args[0])
        sr1 = _load_const(fv.args[0], avoid=sr0)
        _ensure_ready("cat3", [dst_v], [sr0, sr1])
        _emit_alu(sel_b32_vec4(first(dst_v), sr0, first(dst_v), sr1, s0_vec=False, s1_vec=True, s2_vec=False), dst_v, "cat3")
      elif tv.op == "const":
        sr0 = _load_const(tv.args[0])
        _preload_next(step, {sr0})
        _ensure_ready("cat3", [dst_v, val_reg[fv.uid]], [sr0])
        _emit_alu(sel_b32_vec4(first(dst_v), sr0, first(dst_v), first(val_reg[fv.uid]), s0_vec=False, s1_vec=True, s2_vec=True), dst_v, "cat3")
      elif fv.op == "const":
        sr0 = _load_const(fv.args[0])
        _preload_next(step, {sr0})
        _ensure_ready("cat3", [dst_v, val_reg[tv.uid]], [sr0])
        _emit_alu(sel_b32_vec4(first(dst_v), first(val_reg[tv.uid]), first(dst_v), sr0, s0_vec=True, s1_vec=True, s2_vec=False), dst_v, "cat3")
      else:
        _preload_next(step, set())
        _ensure_ready("cat3", [dst_v, val_reg[tv.uid], val_reg[fv.uid]], [])
        _emit_alu(
          sel_b32_vec4(
            first(dst_v), first(val_reg[tv.uid]), first(dst_v), first(val_reg[fv.uid]), s0_vec=True, s1_vec=True, s2_vec=True
          ),
          dst_v,
          "cat3",
        )
      val_reg[n.uid] = dst_v
      in_use[dst_v] = n.uid

    _recycle_dead(step + 1)
    step += 1

  if val_reg.get(root.uid) != out_r and root.op != "const":
    _ensure_ready("cat1", [val_reg[root.uid]], [])
    _emit_alu(mov_f32_vec4(first(out_r), first(val_reg[root.uid]), broadcast=False), out_r, "cat1")
  elif root.op == "const":
    _const_to_vec(out_r, root.args[0])
  asm.code.extend(buf.code)
  return True


def _emit_hr_gather_dag(
  asm: _A6xxAsm,
  root: _VNode,
  acc_r: int,
  tmp_r: int,
  hr_rds: dict[str, int],
  gather_hrs: dict[tuple[tuple[str, ...], int], tuple[int, int, int, int]],
) -> bool:
  """Evaluate a linear/affine epilogue DAG (acc + bias, * scale, + gather_res) using ONLY `acc_r` and `tmp_r`!
  Reads `hr` (packed fp16) normal/gather operands on-the-fly via `cov_f16f32` into `tmp_r`."""
  def _is_leaf(n: _VNode) -> bool:
    return n.op in ("const", "rd", "rd_gather")

  def _load_leaf_into_tmp(n: _VNode, buf: _A6xxAsm) -> bool:
    if n.op == "rd" and n.args[0] in hr_rds:
      buf.emit(cov_f16f32(R(tmp_r, 0), R(hr_rds[n.args[0]], 0), rpt=3), nop(3))
      return True
    if n.op == "rd_gather":
      gk = (n.args[0], n.args[1])
      if gk not in gather_hrs:
        return False
      h0, h1, h2, h3 = gather_hrs[gk]
      ln = gk[1]
      buf.emit(
        cov_f16f32(R(tmp_r, 0), R(h0, ln), rpt=0),
        cov_f16f32(R(tmp_r, 1), R(h1, ln), rpt=0),
        cov_f16f32(R(tmp_r, 2), R(h2, ln), rpt=0),
        cov_f16f32(R(tmp_r, 3), R(h3, ln), rpt=0),
        nop(3),
      )
      return True
    return False

  buf = _A6xxAsm()

  def walk(n: _VNode) -> bool:
    if n.op == "acc":
      return True
    if n.op == "bin" and n.args[0] in ("add", "mul", "sub"):
      op_s, lv, rv = n.args
      # One child must be the acc-subtree, the other a leaf (rd, rd_gather, or const)
      if _is_leaf(rv) and not _is_leaf(lv):
        if not walk(lv):
          return False
        if rv.op == "const":
          val = -rv.args[0] if op_s == "sub" else rv.args[0]
          buf.emit(mov_imm_f32(R(0, 2), val), nop(5))
          fn = mul_f32_vec4 if op_s == "mul" else add_f32_vec4
          buf.emit(fn(R(acc_r, 0), R(acc_r, 0), R(0, 2), s1_vec=False))
          return True
        if not _load_leaf_into_tmp(rv, buf):
          return False
        if op_s == "sub":
          buf.emit(mov_imm_f32(R(0, 2), -1.0), nop(5))
          buf.emit(mad_f32_vec4(R(acc_r, 0), R(0, 2), R(tmp_r, 0), R(acc_r, 0), s0_vec=False, s1_vec=True, s2_vec=True))
        else:
          fn = mul_f32_vec4 if op_s == "mul" else add_f32_vec4
          buf.emit(fn(R(acc_r, 0), R(acc_r, 0), R(tmp_r, 0), s1_vec=True))
        return True
      if op_s in ("add", "mul") and _is_leaf(lv) and not _is_leaf(rv):
        if not walk(rv):
          return False
        if lv.op == "const":
          buf.emit(mov_imm_f32(R(0, 2), lv.args[0]), nop(5))
          fn = mul_f32_vec4 if op_s == "mul" else add_f32_vec4
          buf.emit(fn(R(acc_r, 0), R(acc_r, 0), R(0, 2), s1_vec=False))
          return True
        if not _load_leaf_into_tmp(lv, buf):
          return False
        fn = mul_f32_vec4 if op_s == "mul" else add_f32_vec4
        buf.emit(fn(R(acc_r, 0), R(acc_r, 0), R(tmp_r, 0), s1_vec=True))
        return True
    return False

  if not walk(root):
    return False
  asm.code.extend(buf.code)
  return True


def _reorder_ids(order: str, dims: dict[str, int], id_regs: dict[str, int], temps: list[int]) -> list[int]:
  """Hands out the workgroup's ids in another order, which changes what threads next to each other read.

  `order` has the id ("0", "1" or "2") that each bit of the thread's number goes to, lowest bit first.
  """
  bits = {n: (dims.get(f"lidx{n}", 1) - 1).bit_length() for n in "012"}
  assert all(order.count(n) == bits[n] and dims.get(f"lidx{n}", 1) == 1 << bits[n] for n in "012")
  tid, t, out = temps[0], temps[1], [mov_f32(temps[0], id_regs["lidx0"]), nop(5)]
  sh = bits["0"]
  for n in "12":
    if bits[n]:
      out += [shl_b_imm(t, id_regs[f"lidx{n}"], sh), nop(4), or_b_reg(tid, tid, t), nop(4)]
      sh += bits[n]
  for n in "012":
    if not bits[n]:
      continue
    dst, done = id_regs[f"lidx{n}"], 0
    out += [mov_imm_s32(dst, 0), nop(5)]
    i = 0
    while i < len(order):
      if order[i] != n:
        i += 1
        continue
      j = i
      while j < len(order) and order[j] == n:
        j += 1
      out += [shr_b_imm(t, tid, i), nop(4), and_b_imm(t, t, (1 << (j - i)) - 1), nop(4), shl_b_imm(t, t, done), nop(4), or_b_reg(dst, dst, t), nop(4)]
      done, i = done + j - i, j
  return out


def _half_coord(isam: int, coord_r: int) -> int:
  """The same isam, with x and y in the two halves of one full register."""
  return (isam & ~0x1FF) | (coord_r << 2)


@dataclass
class _LoopRegs:
  fregs: int
  acc: int  # first half register of the sums
  b: list[int]  # the full register each pair of B's texels goes to: lo kk01, lo kk23, hi kk01, hi kk23
  a: list[int]  # the full register each row's texel of A goes to


def _loop_regs(u_m: int) -> _LoopRegs:
  """r0 and r1.xy hold the loop's state.

  The sums start at an odd half register, B's at an even one. Otherwise a mad's three sources clash when they are read, which takes half a
  cycle more per component.
  """
  acc, n_a = 17, min(u_m, 4)
  b0 = (acc + 8 * u_m + 1) // 2
  a0 = b0 + 16
  # the last row's goes to r1.zw
  end = a0 + 2 * (n_a - 1)
  return _LoopRegs((end + 3) // 4, acc, [b0 + 4 * q for q in range(4)], [*range(a0, end, 2), R(1, 2)])


def _packed_rows(spec: _GemmSpec) -> tuple[list[int], int | None] | None:
  """Every row's offset in A, y in the high half, and the step that needs a register when they're too far apart for an immediate."""
  d = [dx + (dy << 16) for dx, dy in zip(spec.a_row_dx, spec.a_row_dy, strict=True)]
  if all(-512 <= x <= 511 for x in d):
    return d, None
  s = d[1] - d[0]
  return (d, s) if all(x == d[0] + i * s for i, x in enumerate(d)) else None


def _emit_loop(asm: _A6xxAsm, spec: _GemmSpec, regs: _LoopRegs) -> None:
  """The loop over k. r0.x, r0.y and r0.w hold the next coordinates in A and B's two halves, x in the low half and y in the high one.

  Each register that a texel goes to first holds its own coordinate. A read is issued as soon as the last mad that needs its register is
  out.
  """
  u_m = spec.u_m
  rows = _packed_rows(spec)
  assert rows is not None
  d, stride = rows
  b_dk, kdx = spec.b_dk_x // 2, spec.b_kk_dx
  ptr_a, ptr_b, cnt, tmp, sreg = R(0, 0), (R(0, 1), R(0, 3)), R(0, 2), R(1, 0), R(1, 1)
  n_a = min(u_m, 4)
  phases = u_m // n_a

  def b_load(q: int) -> tuple[int, int]:
    dst = regs.b[q]
    return add_s_imm(dst, ptr_b[q // 2], kdx[2 * (q % 2)] // 2), _half_coord(isam_u32(dst, 0, spec.tex_b), dst)

  def a_isam(r: int) -> int:
    dst = regs.a[r]
    return _half_coord(isam_f16(2 * dst, 0, spec.tex_a), dst)

  # one iteration's mads, in the order the sums are added up, each with the reads it needs: of B, and of A for rows 0 to 3 or 4 to 7
  ms: list[tuple[int, tuple[str, str]]] = []
  for ph in range(phases):
    order = [(dr, kk) for dr in range(n_a) for kk in range(4)] if phases == 2 and ph == 0 else [(dr, kk) for kk in range(4) for dr in range(n_a)]
    for dr, kk in order:
      for h in range(2):
        acc = regs.acc + 4 * (ph * n_a + dr + u_m * h)
        q = 2 * h + kk // 2
        ms.append((mad_f16_rpt3(acc, 2 * regs.a[dr] + kk, 2 * regs.b[q] + 4 * (kk % 2), acc), (f"rb{q}", f"ra{ph}{dr}")))

  def last_use(read: str) -> int:
    return max(i for i, (_, uses) in enumerate(ms) if read in uses)

  # prologue: pack the coordinates, read the first iteration's texels
  asm.emit(nop(5))

  def rows_ops(rr0: int, base: int, off: int) -> list[tuple[int, bool]]:
    """For each of four rows, the instruction that makes its coordinate, and whether that takes row r - 1's, which then can't be read yet."""
    ops = []
    for r in range(n_a):
      x = d[rr0 + r] - off
      near = -512 <= x <= 511
      ops.append((add_s_imm(regs.a[r], base, x) if near else add_s_reg(regs.a[r], regs.a[r - 1], sreg), not near))
    return ops

  asm.emit(*(b_load(q)[0] for q in range(4)))
  for op, _ in rows_ops(0, ptr_a, 0):
    asm.emit(op, nop(3))
  asm.emit(nop(2))
  asm.emit(*(b_load(q)[1] for q in range(4)), *(a_isam(r) for r in range(n_a)))
  asm.emit(add_s_imm(ptr_b[0], ptr_b[0], b_dk), add_s_imm(ptr_b[1], ptr_b[1], b_dk))
  if phases == 1:
    asm.emit(add_s_imm(ptr_a, ptr_a, spec.a_dk_x))
  asm.emit(nop(3))

  # (first mad it may follow, instruction, its result's name, the results it needs). One with a + only has to be issued, not ready
  queue: list[tuple[int, int, str, tuple[str, ...]]] = []

  def put(at: int, insn: int, makes: str, *needs: str) -> None:
    queue.append((at, insn, makes, needs))

  def put_rows(ph: int, old: int, base: int, off: int, needs: tuple[str, ...]) -> None:
    """The reads of four rows of A, into the registers that phase `old` used."""
    ops = [*rows_ops(4 * ph, base, off), (0, False)]
    for r in range(n_a):
      at = last_use(f"ra{old}{r}")
      put(at, ops[r][0], f"ca{ph}{r}", *([f"ca{ph}{r - 1}"] if ops[r][1] else []), *(needs if ph == 0 or not ops[r][1] else ()))
      put(at, a_isam(r), f"ra{ph}{r}", f"ca{ph}{r}", *([f"+ca{ph}{r + 1}"] if ops[r + 1][1] else []))

  if phases == 2:
    base, off, rem, made = ptr_a, 0, 0, ""
    if not -512 <= d[4] <= 511:
      base, off, rem = tmp, d[4], d[4]
    while rem:
      far = stride is not None and abs(rem) >= abs(stride) > 511
      st = stride if stride is not None and far else max(-512, min(511, rem))
      src = tmp if made else ptr_a
      put(-1, add_s_reg(tmp, src, sreg) if far else add_s_imm(tmp, src, st), made + "t", *([made] if made else []))
      rem, made = rem - st, made + "t"
    put_rows(1, 0, base, off, (made,) if made else ())
    put(last_use("ra03"), add_s_imm(ptr_a, ptr_a, spec.a_dk_x), "pa", *(f"ca1{r}" for r in range(4)))
  for q in range(4):
    coord, read = b_load(q)
    put(last_use(f"rb{q}"), coord, f"cb{q}")
    put(last_use(f"rb{q}"), read, f"rb{q}", f"cb{q}")
  put_rows(0, phases - 1, ptr_a, 0, ("pa",) if phases == 2 else ())
  put(0, add_s_imm(ptr_b[0], ptr_b[0], b_dk), "pb0", "+cb0", "+cb1")
  put(0, add_s_imm(ptr_b[1], ptr_b[1], b_dk), "pb1", "+cb2", "+cb3")
  if phases == 1:
    put(0, add_s_imm(ptr_a, ptr_a, spec.a_dk_x), "pa", *(f"+ca0{r}" for r in range(n_a)))
  put(len(ms) - 8, and_b_imm(tmp, cnt, 0x3FF), "n", *(["+pa"] if phases == 2 else []))
  put(len(ms) - 8, cmps_eq_imm(tmp, 0), "p", "n")
  put(len(ms) - 8, add_s_imm(cnt, cnt, -1), "cnt", "+n")

  start = len(asm.code)
  waiting = {f"rb{q}" for q in range(4)} | {f"ra0{r}" for r in range(n_a)}
  done: dict[str, int] = {}
  cyc = 0

  def drain(i: int, budget: int) -> int:
    """Issues what may follow mad i, at most `budget` instructions, results first used 4 cycles later, 7 by a read."""
    nonlocal cyc
    n = 0
    for it in list(queue):
      at, insn, makes, needs = it
      if n >= budget:
        break
      is_read = (insn >> 61) == 5
      if at > i or any(x.lstrip("+") not in done or (x[0] != "+" and cyc - done[x] < (7 if is_read else 4)) for x in needs):
        continue
      asm.emit(insn)
      if is_read:
        waiting.add(makes)
      done[makes] = cyc
      cyc += 1
      queue.remove(it)
      n += 1
    return n

  for i, (insn, uses) in enumerate(ms):
    if not waiting.isdisjoint(uses):
      insn |= 1 << 60
      waiting.clear()
    asm.emit(insn)
    cyc += 4
    drain(i, 2)
  idle = 0
  while queue:
    if not drain(len(ms), 99):
      asm.emit(nop(0))
      cyc += 1
      idle += 1
      assert idle < 64, queue
  while cyc - done["p"] < 7:
    asm.emit(nop(0))
    cyc += 1
  asm.emit(br_not_p0(start - len(asm.code)))
  # the last reads are for an iteration that never comes. then the sums move down to where the rest expects them
  asm.emit(nop(0, sy=True), nop(2))
  for i in range(regs.acc, regs.acc + 8 * u_m, 4):
    asm.emit(mov_f16(i - 1, i, rpt=3) | (1 << 43))
  asm.emit(nop(4))


# ---- WAVE CONSTANTS ----
# One row of A and 32 columns of B per thread. All 128 threads of a wave need the same 32 columns, so the wave copies them from B's buffer
# to the constant registers once, where otherwise every thread reads its own copy through the texture cache. Each wave has 16 steps of k
# there. A column group's 16 steps are replaced by the next ones as soon as they are added up.


def ldc_k(off_r: int, n: int) -> int:
  """Copies `n` vec4s (a multiple of 4) from UBO 0 to c[a1.x], for the whole wave. `off_r` has the offset in vec4s."""
  return (6 << 61) | (3 << 52) | (3 << 49) | ((n - 1) << 32) | (off_r << 24) | (1 << 22) | (0b011110 << 14) | (3 << 12)


def getwid(dst: int) -> int:
  """The wave's slot on its shader processor. They are given out from 15 down, without gaps if the kernel starts on an idle GPU."""
  return (6 << 61) | (2 << 52) | (3 << 49) | (dst << 32) | (1 << 22) | (0b100101 << 14)


def cov_u32u16(dst_h: int, src: int) -> int:
  return (1 << 61) | (3 << 50) | (2 << 46) | (dst_h << 32) | src


def mova(src_h: int) -> int:
  """a0.x, each thread's own, in half registers"""
  return (1 << 61) | (4 << 50) | (4 << 46) | (0xF4 << 32) | src_h


def mova1(src_h: int) -> int:
  """a1.x, one for the wave, in components. A ldc.k reads it late, so it may only change once (ss) says that the last one has."""
  return (1 << 61) | (1 << 44) | (2 << 50) | (2 << 46) | (0xF5 << 32) | src_h


def mad_f16_rpt3_const(dst_h: int, off: int, a_h: int, acc_h: int) -> int:
  """(rpt3)mad.f16 dst, (r)hc<a0.x + off>, a, (r)acc"""
  assert 0 <= off <= 511
  return (0x63000000 << 32) | (a_h << 47) | (1 << 43) | (3 << 40) | (dst_h << 32) | (1 << 29) | (acc_h << 16) | (1 << 11) | (1 << 10) | off


def _affine(node: ast.expr, dims: dict[str, int]) -> tuple[int, dict[str, int]] | None:
  """`node` as a constant and a factor per id, if it is linear in them."""
  zero = dict.fromkeys(dims, 0)
  c0 = _eval_int_ast(node, zero)
  coef = {d: _eval_int_ast(node, {**zero, d: 1}) - c0 if n > 1 else 0 for d, n in dims.items()}
  for d, n in dims.items():
    if any(_eval_int_ast(node, {**zero, d: i}) != c0 + i * coef[d] for i in range(n)):
      return None
  # no id changes another one's share
  names = [d for d, n in dims.items() if n > 1]
  for pick in itertools.product((0, 1, 2), repeat=len(names)):
    env = {**zero, **{d: (0, 1, dims[d] - 1)[i] for d, i in zip(names, pick, strict=True)}}
    if _eval_int_ast(node, env) != c0 + sum(coef[d] * env[d] for d in names):
      return None
  return c0, coef


_WAVE_K = 16  # steps of k in the constants at once
_WAVE_REGION = 4 * _WAVE_K  # vec4s of them
_WAVE_FREGS = 16  # three waves per uSPTP, six per SP, with constants for eight
_WAVE_A = ((6, 7), (8, 9))  # full registers for A's texels, for the 16 steps being added up and the next ones in turn
_WAVE_OFF = 10  # r10 and r11 have B's next offset for each column group
# r1.w has the next read's place in the constants


@dataclass
class _WaveConst:
  wide_a: bool  # A's texels are read in pairs
  gidx_step: dict[str, int]  # B's offset from one workgroup to the next, in vec4s
  off: list[int]  # and for each of the 8 column groups


def _plan_wave_const(spec: _GemmSpec, a_width: int, b_width: int) -> _WaveConst | None:
  if spec.u_m != 1 or spec.u_n != 32 or len(spec.loops) != 1 or spec.k_iters % (_WAVE_K // 2) or spec.tex_a == spec.tex_b or spec.dot_mode:
    return None
  if (spec.a_dk_x, spec.loops[0][2]) not in ((1, 0), (0, 1)) or spec.b_dk_x != 4 or spec.b_kk_dx != (0, 1, 2, 3):
    return None
  if any(rd.tex_idx == spec.tex_a for rd in spec.ep_reads.values()):
    return None
  if math.prod(d for n, d in spec.dims.items() if n.startswith("lidx")) != 128:
    return None
  ax = _affine(spec.a_base_x, spec.dims)
  wide_a = ax is not None and spec.a_dk_x == 1 and not (a_width % 2 or ax[0] % 2 or any(c % 2 for c in ax[1].values()))
  steps: dict[str, int] | None = None
  off = []
  for x, y in zip(spec.b_base_x, spec.b_base_y, strict=True):
    fx, fy = _affine(x, spec.dims), _affine(y, spec.dims)
    if fx is None or fy is None:
      return None
    c0, st = fy[0] * b_width + fx[0], {d: fy[1][d] * b_width + fx[1][d] for d in spec.dims}
    # a ldc.k starts on a cache line, and every thread of the wave has to want the same columns
    if c0 % 8 or any(c % 8 or (c and d.startswith("lidx")) for d, c in st.items()) or (steps is not None and steps != st):
      return None
    steps = st
    off.append(c0 // 2)
  assert steps is not None
  return _WaveConst(wide_a, {d: c // 2 for d, c in steps.items() if c}, off)


def _wave_a_reads(spec: _GemmSpec, w: _WaveConst, regs: tuple[int, ...]) -> list[int]:
  """The isams for the next steps of k, each followed by the step to the next texel."""
  if w.wide_a:
    reads = [isam_u32(R(r), R(0, 0), spec.tex_a) for r in regs]
  else:
    reads = [isam_f16(R(2 * r + i), R(0, 0), spec.tex_a) for r in regs for i in range(2)]
  at = R(0, 0) if spec.a_dk_x else R(0, 1)
  return [x for rd in reads for x in (rd, add_s_imm(at, at, 1, ss=True))]


def _wave_b_read(i: int) -> list[tuple[int, int]]:
  """Column group i's next steps of k for the constants, with the cycles from one instruction to the next."""
  place = 2 * R(1, 3)
  step = add_s_imm(place, place, 2 * _WAVE_K * (1 if i < 7 else -7)) & ~(1 << 52)  # in half registers
  return [(mova1(place), 0), (step, 0), (ldc_k(R(_WAVE_OFF) + i, _WAVE_K // 2), 6)]


def _wave_prologue(asm: _A6xxAsm, spec: _GemmSpec, w: _WaveConst, id_regs: dict[str, int], t: list[int]) -> None:
  """A's next position goes to r0.xy, a0.x to the wave's place in the constants, r1.w and r10 and r11 get what the reads of B need."""
  asm.eval_int(spec.a_base_x, R(0, 0), id_regs, t)
  if w.wide_a:
    asm.emit(nop(5), shr_b_imm(R(0, 0), R(0, 0), 1))
  asm.eval_int(spec.a_base_y, R(0, 1), id_regs, t)
  base, slot, x = t[0], t[1], t[2]
  asm.emit(mov_imm_s32(base, 0))
  for d, c in w.gidx_step.items():
    asm.emit(mov_imm_s32(x, c), nop(5), mul_u24_reg(x, x, id_regs[d]), nop(5), add_s_reg(base, base, x), nop(5))
  for i, c in enumerate(w.off):
    asm.emit(mov_imm_s32(R(_WAVE_OFF) + i, c))
  asm.emit(nop(5))
  for i in range(8):
    asm.emit(add_s_reg(R(_WAVE_OFF) + i, R(_WAVE_OFF) + i, base))
  asm.pack()
  asm.emit(getwid(slot), nop(5), nop(0, sy=True, ss=True), nop(5))
  asm.emit(and_b_imm(slot, slot, 512 // _WAVE_REGION - 1), nop(5), shl_b_imm(slot, slot, (4 * _WAVE_REGION).bit_length() - 1), nop(5))
  asm.emit(cov_u32u16(2 * R(1, 3), slot), shl_b_imm(x, slot, 1), nop(5), cov_u32u16(2 * slot, x), nop(5), mova(2 * slot), nop(5))
  # the first steps of k
  for i, op in enumerate(_wave_a_reads(spec, w, _WAVE_A[0])):
    asm.emit(*([nop(5)] if i and not i % 2 else []), op)
  asm.emit(nop(5))
  for i in range(8):
    for op, gap in _wave_b_read(i):
      asm.emit(*([nop(gap - 2)] if gap else []), op)
  asm.emit(nop(5))


def _weave(asm: _A6xxAsm, ms: list[int], queue: list[tuple[int, int, int]], tail: list[tuple[int, int, int]]) -> None:
  """The mads `ms`, with the rest put in between as soon as it may go: (first mad it follows, instruction, cycles after the one before).

  `tail` is the loop's counter, with the compare second.
  """
  tail = list(tail)
  cyc = last = p0 = 0
  for i, insn in enumerate(ms):
    asm.emit(insn)
    cyc += 2  # of the 2.5 that a fast one takes
    for lst in (tail, queue):
      if lst and lst[0][0] <= i and cyc - last >= lst[0][2]:
        _, op, _ = lst.pop(0)
        asm.emit(op)
        cyc += 4 if (op >> 40) & 3 and (op >> 61) == 2 else 1
        last = cyc - 1
        if lst is tail:
          p0 = cyc
  for _, op, gap in queue:
    if (wait := gap - (cyc - last)) > 0:
      asm.emit(nop(wait - 1))
      cyc += wait
    asm.emit(op)
    cyc += 1
    last = cyc - 1
  assert not tail
  if p0 and cyc - p0 < 7:
    asm.emit(nop(6 - (cyc - p0)))


def _wave_loop(asm: _A6xxAsm, spec: _GemmSpec, w: _WaveConst, acc_h: int) -> None:
  start = len(asm.code)
  for s in range(2):
    ms = []
    for c in range(8):
      acc = acc_h + 4 * c
      ms += [mad_f16_rpt3_const(acc, 4 * (_WAVE_K * c + kk), 2 * R(_WAVE_A[s][kk // 8]) + kk % 8, acc) for kk in range(_WAVE_K)]
    ms[0] |= (1 << 60) | (1 << 44)
    # (first mad it may follow, instruction, cycle distance to the one before it in the queue)
    queue = [(0, add_s_imm(R(_WAVE_OFF + i), R(_WAVE_OFF + i), _WAVE_K // 2) | (1 << 43) | (3 << 40), 0) for i in range(2)]
    queue += [(1, x, 0 if i % 2 else 7) for i, x in enumerate(_wave_a_reads(spec, w, _WAVE_A[1 - s]))]
    queue += [(_WAVE_K * (i + 1) - 1, op, gap) for i in range(8) for op, gap in _wave_b_read(i)]
    tail: list[tuple[int, int, int]] = []
    if s == 1:
      n = len(ms)
      tail = [(n - 12, and_b_imm(R(1, 0), R(0, 2), 0x3FF), 0), (n - 11, cmps_eq_imm(R(1, 0), 0), 4), (n - 10, add_s_imm(R(0, 2), R(0, 2), -1), 0)]
    _weave(asm, ms, queue, tail)
  asm.emit(br_not_p0(start - len(asm.code)), nop(0, sy=True, ss=True), nop(5))


# ---- ROWS IN CONSTANTS ----
# The same with A and B swapped, for an A of few rows, and twice as fast: a mad takes half the cycles if its first source is one constant
# at a fixed address and the others are registers. A thread makes 4 columns of 16 or 12 rows. All threads of a wave need the same rows,
# which the wave copies to the constants, and each reads its own columns of B. B is stored with its columns next to each other, so that a
# wave's reads fill whole cache lines, and A with the rows that a thread makes next to each other, so that one ldc.k copies 4 steps of k.
#
# A fixed address means that the waves that run at once on a shader processor can't share the code of the loop. Each of its wave slots
# has a copy. The ones in use have to fit in the instruction cache, which holds 1024 instructions. Past that it's half as fast.

_ROW_TILES = (16, 12)  # rows per thread
_ROW_SLOTS = 8  # waves that can have constants of their own
_ROW_GROUP = 8  # vec4s of constants for 4 steps of k: 16 rows, whether 12 or all are used
_ROW_B = R(10, 0)  # the first register of B's texels

# Six waves with 16 registers run at once on a shader processor, or eight with 12: a third less of B's texels, and nothing free but them when
# the loop is done. With that many waves, one can wait for its constants and its texels without anything standing still.
_ROW_STEPS_12_REGS = 4


def row_wave_tile(batches: int, height: int, width: int, k: int, cols: int) -> tuple[int, int] | None:
  """Rows per thread and threads per wave for a multiply that suits this, or None. The rows are an image's pixels."""
  rows = height * width
  # the smaller ones split K between threads, which adds up in another order
  if batches * rows * cols <= 16384 or k % 16 or not 64 <= k <= 4096 or cols % 4 or cols > 4096 or rows > 128:
    return None
  # a thread has parts of a line of the image or whole lines. Otherwise, whatever writes A has to work out where each pixel goes
  tiles = _ROW_TILES if width == 1 else _ROW_TILES[:1]
  u_m = next((u for u in tiles if rows % u == 0 and (width % u == 0 or u % width == 0)), None)
  threads = next((t for t in (128, 96) if cols // 4 % t == 0), None)
  return (u_m, threads) if u_m is not None and threads is not None else None


def mad_f16_const_rpt3(dst_h: int, c_h: int, b_h: int, acc_h: int) -> int:
  """(rpt3)mad.f16 dst, hc[c_h], (r)b, (r)acc"""
  return (0x63000000 << 32) | (b_h << 47) | (3 << 40) | (dst_h << 32) | (1 << 29) | (acc_h << 16) | (1 << 15) | (1 << 12) | c_h


def mova1_imm(val: int) -> int:
  """a1.x, in components. Like mova1 it waits for the last ldc.k."""
  return (1 << 61) | (1 << 54) | (1 << 44) | (2 << 50) | (2 << 46) | (0xF5 << 32) | val


def jump(rel: int) -> int:
  return (0x01000000 << 32) | (rel & 0xFFFFFFFF)


@dataclass
class _RowConst:
  off: int  # the first group's offset in A, in vec4s
  gidx_step: dict[str, int]  # and what each workgroup id adds to it
  col_step: int  # from a read of B for steps 0 and 1 to the one for 2 and 3, y in the high half
  k4_step: int  # and from there to the next 4 steps' first
  steps: int  # steps of k per turn of the loop. each half's texels of B are read while the other half is added up

  @property
  def regs(self) -> int:
    """The first register after B's texels, or r0.x with 12 registers. In it are the coordinates of each half's first read, `col_step` and `k4_step`, and in the
    next one the last group's offset in A, the wave's slot and the turns that are left."""
    return R(0, 0) if self.steps == _ROW_STEPS_12_REGS else _ROW_B + self.steps * 2

  @property
  def fregs(self) -> int:
    return 12 if self.steps == _ROW_STEPS_12_REGS else self.regs // 4 + 2


def _plan_row_const(spec: _GemmSpec, a_width: int, b_width: int, all_at_once: bool = False) -> _RowConst | None:
  if spec.u_m not in _ROW_TILES or spec.u_n != 4 or len(spec.loops) != 1 or spec.tex_a == spec.tex_b:
    return None
  if any(rd.tex_idx == spec.tex_b for rd in spec.ep_reads.values()) or spec.k_iters < 8:
    return None
  if math.prod(d for n, d in spec.dims.items() if n.startswith("lidx")) > 128:
    return None
  fx, fy, bx = (_affine(x, spec.dims) for x in (spec.a_base_x, spec.a_base_y, spec.b_base_x[0]))
  if fx is None or fy is None or bx is None:
    return None
  # a ldc.k starts on a cache line, and every thread of the wave has to want the same rows
  off, step = fy[0] * a_width + fx[0], {d: fy[1][d] * a_width + fx[1][d] for d in spec.dims}
  if spec.a_dk_x != 2 * _ROW_GROUP or any(x % 8 or (x and d.startswith("lidx")) for d, x in (("", off), *step.items())):
    return None
  if spec.a_row_dx != list(range(spec.u_m)) or any(spec.a_row_dy):
    return None
  # B's texels are read in pairs, two steps of k each
  kx, ky = spec.b_kk_dx, spec.b_kk_dy
  if (kx[1], kx[3], ky[1], ky[3]) != (kx[0] + 1, kx[2] + 1, ky[0], ky[2]) or any(x % 2 for x in (b_width, spec.b_dk_x, kx[2], bx[0], *bx[1].values())):
    return None
  col = (kx[2] - kx[0]) // 2 + (ky[2] - ky[0] << 16)
  # Two waves take turns on a core, so that one adds up while the other waits for its texels. With fewer waves, the texels have to be asked for
  # earlier. The copies of the loop that are in use still have to fit in the instruction cache.
  waves = math.prod(d for n, d in spec.dims.items() if n.startswith("gidx"))
  steps = next((s for n, s in ((4, 24), (6, 16), (8, 12)) if waves <= n), 8)
  if all_at_once:
    if not 12 < waves <= 16:
      return None
    steps = _ROW_STEPS_12_REGS
  return _RowConst(off // 2, {d: c // 2 for d, c in step.items() if c}, col, spec.b_dk_x // 2 + (spec.b_dk_y << 16) - col, steps)


def _row_b_reads(spec: _GemmSpec, w: _RowConst, half: int) -> list[list[int]]:
  """The reads of B for half a turn, two steps of k each. Each one makes the next one's coordinate, in the register that is read to."""
  n = w.steps // 4
  out = []
  for i in range(n):
    dst = _ROW_B + 4 * (half * n + i)
    at, then = dst if i else w.regs + half, dst + 4 if i < n - 1 else w.regs + 1 - half
    out.append([add_s_reg(then, at, w.regs + 2 + (half * n + i) % 2), _half_coord(isam_u32(dst, 0, spec.tex_b), at)])
  return out


def _row_a_read(w: _RowConst, slot: int, group: int) -> list[list[int]]:
  """Copies the next 4 steps of k of all rows to the constants."""
  at = w.regs + 4
  return [[mova1_imm(4 * _ROW_GROUP * (slot * w.steps // 4 + group)), add_s_imm(at, at, _ROW_GROUP)], [ldc_k(at, _ROW_GROUP)]]


def _row_prologue(asm: _A6xxAsm, spec: _GemmSpec, w: _RowConst, id_regs: dict[str, int], t: list[int]) -> None:
  """The coordinate of B's first read, x in the low half, the offset in A less one group, and the wave's slot"""
  x, at, off, slot, left = t[0], w.regs, w.regs + 4, w.regs + 5, w.regs + 6
  if w.steps == _ROW_STEPS_12_REGS:
    asm.emit(nop(5), mov_f32(R(1, 3), R(0, 2)), nop(5))
  asm.eval_int(spec.b_base_x[0], at, id_regs, t)
  asm.eval_int(spec.b_base_y[0], x, id_regs, t[1:])
  asm.emit(nop(5), shr_b_imm(at, at, 1), shl_b_imm(x, x, 16), nop(5), or_b_reg(at, at, x))
  asm.emit(mov_imm_s32(at + 2, w.col_step), mov_imm_s32(at + 3, w.k4_step), mov_imm_s32(off, w.off - _ROW_GROUP))
  asm.emit(mov_imm_s32(left, 4 * spec.k_iters // w.steps - 1))
  for d, c in w.gidx_step.items():
    asm.emit(mov_imm_s32(x, c), nop(5), mul_u24_reg(x, x, id_regs[d]), nop(5), add_s_reg(off, off, x), nop(5))
  asm.pack()
  asm.emit(getwid(slot), nop(5), nop(0, sy=True, ss=True), nop(5))
  asm.emit(and_b_imm(slot, slot, _ROW_SLOTS - 1), nop(5))


def _row_loop(asm: _A6xxAsm, spec: _GemmSpec, w: _RowConst, acc_h: int) -> None:
  steps, at_slot, left = w.steps, w.regs + 5, w.regs + 6
  half, groups = steps // 2, steps // 4
  rest = 4 * spec.k_iters % steps

  def mads(slot: int, k: int) -> list[int]:
    base = 8 * _ROW_GROUP * (slot * groups + k // 4) + k % 4
    ms = [mad_f16_const_rpt3(acc_h + 4 * r, base + 4 * r, 2 * _ROW_B + 4 * k, acc_h + 4 * r) for r in range(spec.u_m)]
    return [ms[0] | (_SY if k in (0, half) else 0) | (_SS if k % 4 == 0 else 0), *ms[1:]]

  def weave(ms: list[int], at: dict[int, list[list[int]]]) -> None:
    """`ms`, with what `at` has for after the mads of step k put in between. Two mads from one to the next are enough for any result."""
    queue: list[list[int]] = []
    for i, m in enumerate(ms):
      asm.emit(m)
      queue += at.pop(i // spec.u_m, []) if i % spec.u_m == 0 else []
      if i % 2 and queue:
        asm.emit(*queue.pop(0))
    assert not queue and not at

  ends, tails, skip = [], [], None

  def leave(to: list[int]) -> None:
    to.append(len(asm.code))
    asm.emit(0)

  asm.emit(nop(0, sy=True, ss=True))
  for ops in _row_b_reads(spec, w, 0):
    asm.emit(*ops, nop(5))
  for slot in reversed(range(_ROW_SLOTS)):
    if skip is not None:
      asm.code[skip] = br_not_p0(len(asm.code) - skip)
    if slot:
      asm.emit(cmps_eq_imm(at_slot, slot), nop(6))
      skip = len(asm.code)
      asm.emit(0)
    # what the first turn needs
    for group in range(max(groups - 1, 1)):
      for ops in _row_a_read(w, slot, group):
        asm.emit(*ops, nop(5))
    start = len(asm.code)
    # as soon as 4 steps are added up their constants are replaced, and so are a half's texels
    at: dict[int, list[list[int]]] = {k: [] for k in range(steps)}
    at[0] += _row_b_reads(spec, w, 1)
    if groups > 1:
      at[0] += _row_a_read(w, slot, groups - 1)
    for group in range(groups - 1):
      at[4 * group + 4] += _row_a_read(w, slot, group)
    at[half] += _row_b_reads(spec, w, 0)
    at[steps - 1] += [[cmps_eq_imm(left, 0), add_s_imm(left, left, -1)]]
    last: list[list[int]] = [[]]
    if groups == 1:
      step, *last = _row_a_read(w, slot, 0)
      at[steps - 1] += [step]
    weave([m for k in range(steps) for m in mads(slot, k)], at)
    asm.emit(*last[0])
    asm.emit(br_not_p0(start - len(asm.code)))
    if slot or rest:
      leave(tails if rest else ends)
  # the steps that are left come after all the loops, so that these stay close together
  for slot, i in zip(reversed(range(_ROW_SLOTS)), tails, strict=False):
    asm.code[i] = jump(len(asm.code) - i)
    asm.emit(nop(0, sy=True, ss=True))
    weave([m for k in range(rest) for m in mads(slot, k)], {0: _row_b_reads(spec, w, 1)} if rest > half else {})
    leave(ends)  # what comes after a branch may still be moved by the epilogue's pack
  for i in ends:
    asm.code[i] = jump(len(asm.code) - i)
  # where the other loops leave the counter
  if steps == _ROW_STEPS_12_REGS:
    asm.emit(nop(0, sy=True, ss=True), mov_f32(R(0, 2), R(1, 3)), nop(5))
  asm.emit(nop(0, sy=True, ss=True), add_s_imm(R(0, 2), R(0, 2), -(4 * spec.k_iters // steps)), nop(5))


def _row_epilogue_12_regs(asm: _A6xxAsm, spec: _GemmSpec, acc_h: int, ids: dict[str, int], half_tex: frozenset[int]) -> None:
  """One or two columns of a row at a time. The results go where the sums were, as the half floats that are written."""
  writes = [(wr, _match_vec4_write(wr.lane_asts, spec.ep_float_defs, spec.buf_map)) for wr in spec.writes]
  reads: set[str] = set()
  for wr, _ in writes:
    for lane in wr.lane_asts:
      _collect_refs(lane, spec.ep_float_defs, set(), reads)
  if len(reads) != 1 or any(m is None for _, m in writes):
    raise ValueError("Only for a bias that all rows share")
  writes.sort(key=lambda w: w[1][1] if w[1] is not None else (0, 0))
  rd = spec.ep_reads[next(iter(reads))]
  if rd.tex_idx not in half_tex:
    raise ValueError("The bias has to fit in two registers")
  bias_h, at, tmp = R(20, 0), R(10, 2), [R(0, 2), R(1, 3), *(R(11, c) for c in range(4))]
  asm.eval_int(rd.x_ast, R(10, 0), ids, tmp)
  asm.eval_int(rd.y_ast, R(10, 1), ids, tmp)
  asm.emit(nop(5), isam_f16(bias_h, R(10, 0), rd.tex_idx))
  asm.eval_int(writes[0][0].x_ast, at, ids, tmp)
  asm.eval_int(writes[0][0].y_ast, at + 1, ids, tmp)
  asm.emit(nop(5), nop(0, sy=True))
  # From here on the ids aren't needed. Each row that is done leaves another pair, and every second one another place for a row's results. The
  # ones that weren't used for longest come first, so that the scheduler can work on several columns at once.
  pairs, quads = [R(0, 0), R(0, 3), R(1, 1)], [R(11, 0)]
  consts = (R(0, 2), R(1, 3))
  for i, (wr, m) in enumerate(writes):
    assert m is not None
    if i:
      dx, dy = (_const_diff(a, b, spec.dims) for a, b in ((wr.x_ast, writes[i - 1][0].x_ast), (wr.y_ast, writes[i - 1][0].y_ast)))
      if dx is None or dy is None or not -512 <= dx <= 511 or not -512 <= dy <= 511:
        raise ValueError("The rows aren't a short way apart")
      asm.add_imm(at, at, dx)
      asm.add_imm(at + 1, at + 1, dy)
    root, (rr, hn) = m
    assert (rr, hn) == (i, 0)
    acc, out = acc_h + 4 * i, quads.pop(0)
    lanes = 2 if len(pairs) >= 5 else 1
    for c in range(0, 4, lanes):
      if lanes == 2:
        regs, pairs = pairs[:5], pairs[5:] + pairs[:5]
      else:
        regs = [p + q for p in pairs for q in range(2)][:5]
      asm.emit(cov_f16f32(regs[0], acc + c, rpt=lanes - 1), cov_f16f32(regs[1], bias_h + c, rpt=lanes - 1), nop(3))
      at_v = [*regs[:2], out + c, *regs[2:]]
      if not _emit_vec4_dag(asm, root, 2, 0, dict.fromkeys(reads, 1), [2, 3, 4, 5], set(), lanes, at_v.__getitem__, consts):
        raise ValueError("Too many values at once")
    asm.emit(nop(5, ss=True), stib_f32_4(out, at), nop(0, ss=True))
    quads.append(out)
    if i % 2 and len(pairs) >= 6:
      quads.append(acc // 2 - 2)
      pairs.remove(acc // 2 - 2)
    else:
      pairs.append(acc // 2)


def _assemble_gemm(
  spec: _GemmSpec,
  cl_abi: bool = True,
  wide_b: bool = False,
  order: str = "",
  wave: _WaveConst | _RowConst | None = None,
  half_tex: frozenset[int] = frozenset(),
  wide_out: bool = False,
) -> tuple[list[int], int, int, int]:
  """Assemble A6xx machine code for `spec`. Returns `(insns, fregs, hregs, shmem_bytes)`.

  `cl_abi`: an OpenCL dispatch (CP_RUN_OPENCL) adds the group offsets in c7.xyz. CP_EXEC_CS, which IR3 kernels use, has none.
  `wide_b`: B's texture is bound as RGBA32_UINT at half the width, so kk=0,1 and kk=2,3 are read in one go.
  `wide_out`: so is the written image, and the eight results of a thread are written two at a time once all are there.
  """
  asm = _A6xxAsm()
  u_m, u_n = spec.u_m, spec.u_n
  is_8x8 = u_m == 8 and u_n == 8
  is_3x8 = u_m == 3 and u_n == 8
  is_4x4 = u_m == 4 and u_n == 4
  is_1x4 = u_m == 1 and u_n == 4
  is_1x8 = u_m == 1 and u_n == 8
  is_gemv = is_1x4 or is_1x8

  # Register footprints under MERGEDREGS:
  #   8x8: fregs=16, hregs=32 (eff=16 -> 3 waves/SP!)
  #        r0..r1 loop state, hr4..hr19 (r2..r9) = 16 accs, hr20..hr27 (r10..r13) = 8 B, hr28..hr31 (r14..r15) = 4 A
  #   4x8: fregs=12, hregs=24 (eff=12 -> 4 waves/SP!!)
  #        r0..r1 loop state, hr4..hr11 (r2..r5) = 8 accs,  hr12..hr19 (r6..r9)   = 8 B, hr20..hr23 (r10..r11) = 4 A
  #   4x4: fregs=10, hregs=20 (eff=10 -> 4 waves/SP, 8 isams/iter, 6 epilogue vec4 regs!)
  #        r0..r1 loop state, hr4..hr7  (r2..r3) = 4 accs,  hr8..hr11  (r4..r5)   = 4 B, hr12..hr15 (r6..r7)   = 4 A
  #   1x8: fregs=10, hregs=20 (eff=10 -> 4 waves/SP, B=1 GEMV, 9 isams/iter, r3..r8 = 6 epilogue vec4 regs!)
  #        r0..r1 loop state, hr4..hr5  (r2)     = 2 accs,  hr8..hr15  (r4..r7)   = 8 B, hr16       (r8.xy)    = 1 A
  #   1x4: fregs=10, hregs=20 (eff=10 -> 4 waves/SP, B=1 GEMV, 2x K-unroll 10 isams/iter, r3..r8 = 6 epilogue vec4 regs!)
  #        r0..r1 loop state, hr4       (r2.xy)  = 1 acc,   hr8..hr15  (r4..r7)   = 8 B, hr16..hr17 (r8)       = 2 A
  if isinstance(wave, _RowConst):
    fregs, hregs = wave.fregs, 2 * wave.fregs
    acc_lo_hr, acc_hi_hr = 4, 4   # hr4..hr19
    b_lo_hr, b_hi_hr, a_hr = 0, 0, 0
    ep_base_r = 10
  elif wave is not None:
    fregs, hregs = _WAVE_FREGS, 2 * _WAVE_FREGS
    acc_lo_hr, acc_hi_hr = 4, 5   # hr4..hr11
    b_lo_hr, b_hi_hr, a_hr = 0, 0, 0
    ep_base_r = 6
  elif is_8x8:
    fregs, hregs = 16, 32
    acc_lo_hr, acc_hi_hr = 4, 12  # hr4..hr11 (lo), hr12..hr19 (hi)
    b_lo_hr, b_hi_hr = 20, 24     # hr20..hr23 (r10..11), hr24..hr27 (r12..13)
    a_hr = 28                     # hr28..hr31 (r14..15)
    ep_base_r = 10                # r10..r15 free in epilogue (6 vec4 = 24 scalars!)
  elif is_4x4:
    fregs, hregs = 10, 20
    acc_lo_hr, acc_hi_hr = 4, 4   # hr4..hr7 (4 accs only!)
    b_lo_hr, b_hi_hr = 8, 8       # hr8..hr11 (r4..5)
    a_hr = 12                     # hr12..hr15 (r6..7)
    ep_base_r = 4                 # r4..r9 free in epilogue (6 vec4 = 24 scalars!)
  elif is_1x4:
    fregs, hregs = 10, 20
    acc_lo_hr, acc_hi_hr = 4, 4   # hr4 (1 acc; in dot_mode hr4..hr7 -> h-reduced to hr4!)
    b_lo_hr, b_hi_hr = 8, 12      # hr8..hr11 (r4..5) + hr12..hr15 (r6..7) for 2x K-unroll!
    a_hr = 16                     # hr16..hr17 (r8)
    ep_base_r = 4 if spec.dot_mode else 3  # r4..r9 (dot) or r3..r8 (outer) = 6 vec4 regs!
  elif is_1x8:
    if spec.dot_mode:
      fregs, hregs = 12, 24
      acc_lo_hr, acc_hi_hr = 4, 5  # hr4..hr11 during K loop -> h-reduced to hr4 (lo), hr5 (hi)!
      b_lo_hr, b_hi_hr = 12, 16    # hr12..hr15 (r6..7), hr16..hr19 (r8..9)
      a_hr = 20                    # hr20 (r10.xy)
      ep_base_r = 6                # r6..r11 = 6 vec4 regs!
    else:
      fregs, hregs = 10, 20
      acc_lo_hr, acc_hi_hr = 4, 5  # hr4 (lo), hr5 (hi)
      b_lo_hr, b_hi_hr = 8, 12     # hr8..hr11 (r4..5), hr12..hr15 (r6..7)
      a_hr = 16                    # hr16 (r8.xy)
      ep_base_r = 3                # r3..r8 = 6 vec4 regs!
  elif is_3x8:
    fregs, hregs = 12, 24
    acc_lo_hr, acc_hi_hr = 4, 7   # hr4..hr6 (lo), hr7..hr9 (hi)
    b_lo_hr, b_hi_hr = 12, 16     # hr12..hr15 (r6..r7), hr16..hr19 (r8..r9)
    a_hr = 20                     # hr20..hr22 (r10.xy, r10.zw, r11.xy)
    ep_base_r = 6                 # r6..r11 free in epilogue (6 vec4 = 24 scalars!)
  else:
    fregs, hregs = 12, 24
    acc_lo_hr, acc_hi_hr = 4, 8   # hr4..hr7 (lo), hr8..hr11 (hi)
    b_lo_hr, b_hi_hr = 12, 16     # hr12..hr15 (r6..7), hr16..hr19 (r8..9)
    a_hr = 20                     # hr20..hr23 (r10..11)
    ep_base_r = 6                 # r6..r11 free in epilogue (6 vec4 = 24 scalars!)

  # ---- PROLOGUE: read hardware IDs into r2..r3 (before zeroing accs hr4..!) ----
  # lidx0=r0.x, lidx1=r0.y, lidx2=r0.z; gidx0=r51.w+c7.x, gidx1=r52.x+c7.y, gidx2=r52.y+c7.z
  # Save lidx0..2 into r2.x, r2.y, r2.z; compute gidx0..2 into r3.x, r3.y, r3.z.
  asm.emit(
    mov_f32(R(2, 0), R(0, 0), sy=True) if "lidx0" in spec.dims else mov_imm_s32(R(2, 0), 0, sy=True),
    mov_f32(R(2, 1), R(0, 1)) if "lidx1" in spec.dims else mov_imm_s32(R(2, 1), 0),
    mov_f32(R(2, 2), R(0, 2)) if "lidx2" in spec.dims else mov_imm_s32(R(2, 2), 0),
    mov_f32(R(3, 0), 0xCF) if "gidx0" in spec.dims else mov_imm_s32(R(3, 0), 0),
    mov_f32(R(3, 1), 0xD0) if "gidx1" in spec.dims else mov_imm_s32(R(3, 1), 0),
    mov_f32(R(3, 2), 0xD1) if "gidx2" in spec.dims else mov_imm_s32(R(3, 2), 0),
    nop(5),
  )
  if cl_abi and "gidx0" in spec.dims:
    asm.emit(add_s_const(R(3, 0), R(3, 0), 0x1C))
  if cl_abi and "gidx1" in spec.dims:
    asm.emit(add_s_const(R(3, 1), R(3, 1), 0x1D))
  if cl_abi and "gidx2" in spec.dims:
    asm.emit(add_s_const(R(3, 2), R(3, 2), 0x1E))
  asm.emit(nop(5))
  id_regs = {
    "lidx0": R(2, 0),
    "lidx1": R(2, 1),
    "lidx2": R(2, 2),
    "gidx0": R(3, 0),
    "gidx1": R(3, 1),
    "gidx2": R(3, 2),
  }
  # Temps available in prologue: r4..(fregs-1) (all dead before acc zeroing!)
  p_temps = [R(r, c) for r in range(4, fregs) for c in range(4)]
  if order:
    asm.emit(*_reorder_ids(order, spec.dims, id_regs, p_temps))

  # Pack lidx bits into r0.z[17:10], k_rem=(k_iters-1) into r0.z[9:0], b_base_y[0] into r0.z[31:18]!
  lidx_layout: list[tuple[str, int, int]] = []  # (name, shift, mask)
  bit_pos = 10
  for lname in ("lidx0", "lidx1", "lidx2"):
    if lname in spec.dims and spec.dims[lname] > 1:
      nb = (spec.dims[lname] - 1).bit_length()
      lidx_layout.append((lname, bit_pos, (1 << nb) - 1))
      bit_pos += nb
  assert bit_pos <= 18

  # Check if we can use the zero-bubble Software-Pipelined (SWP) loop (1-loop 8x8 or 128-thread 4x8, K4 >= 32)!
  by_diff = _const_diff(spec.b_base_y[1], spec.b_base_y[0], spec.dims)
  assert by_diff is not None
  kdx = spec.b_kk_dx
  wg_sz = spec.dims.get("lidx0", 1) * spec.dims.get("lidx1", 1) * spec.dims.get("lidx2", 1)
  g_tot = spec.dims.get("gidx0", 1) * spec.dims.get("gidx1", 1) * spec.dims.get("gidx2", 1)
  a_unif_s: int | None = None
  if u_m >= 2:
    _d0 = spec.a_row_dx[1] - spec.a_row_dx[0]
    if spec.a_row_dx[0] == 0 and all(spec.a_row_dx[i] == i * _d0 for i in range(u_m)):
      a_unif_s = _d0

  swp_mode: str | None = None
  if (
    not is_gemv
    and len(spec.loops) == 1
    and spec.k_iters >= 16
    and (is_8x8 or (not is_4x4 and wg_sz in (60, 96, 104, 120, 128)))
    and not (wg_sz > 128 and g_tot <= 4)
    and spec.dims.get("lidx0", 1) != 32
  ):
    if all(-512 <= d <= 511 for d in spec.a_row_dx):
      swp_mode = "imm"
    elif by_diff == 0 and a_unif_s is not None:
      swp_mode = "lin_r1w"
    elif all(-512 <= d <= 511 for d in spec.a_row_dx[: min(4, u_m)]) and (
      not is_8x8 or all(-512 <= spec.a_row_dx[rr] - spec.a_row_dx[4] <= 511 for rr in range(4, 8))
    ):
      swp_mode = "hi_base"

  loop_regs, loop_rows = None, _packed_rows(spec)
  if wide_b and u_n == 8 and len(spec.loops) == 1 and by_diff == 0 and loop_rows is not None:
    swp_mode = "imm"
    loop_regs = _loop_regs(u_m)
    fregs, hregs = max(fregs, loop_regs.fregs), max(hregs, 2 * loop_regs.fregs)

  # 1x4 2x K-unroll eligibility (10 isam_f16 per (sy) for high DRAM bandwidth on B=1 GEMV!)
  unroll_1x4 = (
    is_1x4
    and len(spec.loops) == 1
    and spec.k_iters >= 2
    and spec.k_iters % 2 == 0
    and abs(spec.a_dk_x) <= 255
    and abs(spec.b_dk_x) <= 255
    and all(-512 <= d + spec.b_dk_x <= 511 for d in kdx)
  )

  # Evaluate loop state into r0.x (a_x), r0.y (b_x_lo), r0.w (b_x_hi), r1.y (a_y0), and r0.z (packed)!
  asm.eval_int(spec.a_base_x, R(0, 0), id_regs, p_temps)
  asm.eval_int(spec.b_base_x[0], R(0, 1), id_regs, p_temps)
  asm.eval_int(spec.b_base_x[1], R(0, 3), id_regs, p_temps)
  asm.eval_int(spec.a_base_y, R(1, 1), id_regs, p_temps)
  wide_b = wide_b and (u_n == 8 or unroll_1x4)
  b_dk_x = spec.b_dk_x
  if wide_b:
    asm.emit(nop(5), shr_b_imm(R(0, 1), R(0, 1), 1), shr_b_imm(R(0, 3), R(0, 3), 1))
    b_dk_x //= 2

  a_lin_stride: int | None = None
  k_step = wave.steps // 4 if isinstance(wave, _RowConst) else _WAVE_K // 2 if wave is not None else 1
  loop_iters_packed = (spec.k_iters // 2) if unroll_1x4 else spec.k_iters // k_step
  if swp_mode is not None:
    # SWP: keep b_y0 in r1.z, and b_y1 (or uniform A row stride S when by_diff==0) in r1.w!
    asm.eval_int(spec.b_base_y[0], R(1, 2), id_regs, p_temps)
    asm.emit(nop(5))
    if swp_mode == "lin_r1w":
      assert a_unif_s is not None
      asm.emit(mov_imm_s32(R(1, 3), a_unif_s))
    else:
      asm.emit(mov_f32(R(1, 3), R(1, 2)) if by_diff == 0 else add_s_imm(R(1, 3), R(1, 2), by_diff))
    asm.emit(mov_imm_s32(R(0, 2), loop_iters_packed - 1), nop(5))
    for lname, sh, _ in lidx_layout:
      asm.emit(shl_b_imm(p_temps[0], id_regs[lname], sh), nop(4), or_b_reg(R(0, 2), R(0, 2), p_temps[0]), nop(4))
  else:
    asm.eval_int(spec.b_base_y[0], p_temps[0], id_regs, p_temps[1:])
    asm.emit(nop(5))
    dy01 = (spec.a_row_dy[1] - spec.a_row_dy[0]) if u_m >= 2 else 0
    asm.emit(mov_f32(R(1, 3), R(1, 1)) if dy01 == 0 else add_s_imm(R(1, 3), R(1, 1), dy01))  # r1.w = a_y1
    # Assemble packed r0.z = (loop_iters - 1) | sum(lidx << sh) | (b_y0 << 18)
    asm.emit(mov_imm_s32(R(0, 2), loop_iters_packed - 1), nop(5))
    asm.emit(shl_b_imm(p_temps[0], p_temps[0], 18), nop(4), or_b_reg(R(0, 2), R(0, 2), p_temps[0]), nop(4))
    for lname, sh, _ in lidx_layout:
      asm.emit(shl_b_imm(p_temps[1], id_regs[lname], sh), nop(4), or_b_reg(R(0, 2), R(0, 2), p_temps[1]), nop(4))

    # If multi-loop (2 or 3 nested conv loops), stash outer loop counters in r1.z and r1.w!
    # Otherwise, if A rows have a large uniform x-stride (e.g. Attn@V), stash S in r1.z and 2*S in r1.w!
    if len(spec.loops) >= 2:
      asm.emit(mov_imm_s32(R(1, 2), spec.loops[1][0]))
      if len(spec.loops) >= 3:
        asm.emit(mov_imm_s32(R(1, 3), spec.loops[2][0]))
    elif any(abs(d) > 511 for d in spec.a_row_dx) and a_unif_s is not None:
      a_lin_stride = a_unif_s
      asm.emit(mov_imm_s32(R(1, 2), a_unif_s), mov_imm_s32(R(1, 3), 2 * a_unif_s))

  if isinstance(wave, _RowConst):
    _row_prologue(asm, spec, wave, id_regs, [R(r, c) for r in (4, 5) for c in range(4)])
  elif wave is not None:
    _wave_prologue(asm, spec, wave, id_regs, [R(r, c) for r in (4, 5) for c in range(4)])

  # Zero all accumulators
  n_zero_acc = (u_n if spec.dot_mode else (2 if unroll_1x4 else (u_m * (u_n // 4))))
  asm.emit(mov_f16_imm0(R(acc_lo_hr, 0)), nop(4))
  for hi in range(acc_lo_hr, acc_lo_hr + n_zero_acc):
    asm.emit(mov_f16(R(hi, 0), R(acc_lo_hr, 0), rpt=3))
  if wave is None:
    asm.pack()
  else:
    asm.emit(nop(4))

  # ---- INNER LOOP ----
  # Helper for B x-coord + kk offset (add_s_imm works for any alignment at 1-cycle latency)
  def _b_x_op(dst: int, base: int, dx: int) -> int:
    return mov_f32(dst, base) if dx == 0 else add_s_imm(dst, base, dx)

  # Helper for A coord (x, y) into arbitrary destination vec4 regs (self-destructive isam, ZERO (ss) stalls!).
  # Tracks exact ALU cycle count per dst register so multi-step adds NEVER violate Adreno 630's 4-cycle RAW hazard.
  def _emit_a_coords_into(base_x_reg: int, base_x_off: int, targets: list[tuple[int, int]]) -> list[int]:
    """Compute (x, y) coords for `targets = [(rr, dst_pair_reg), ...]` where dst_pair_reg is R(r, 0) or R(r, 2).
    `base_x_reg` holds `a_x + base_x_off`; `R(1, 1)` holds constant `a_base_y`."""
    # Fast path for large uniform linear stride (r1.z = S, r1.w = 2*S, base_x_reg = a_x + base_x_off):
    if a_lin_stride is not None:
      S = a_lin_stride
      if all((spec.a_row_dx[rr] - base_x_off) in (0, S, 2 * S, 3 * S) for rr, _ in targets):
        out: list[int] = []
        r_s1: int | None = None
        for rr, dreg in targets:
          off = spec.a_row_dx[rr] - base_x_off
          if off == 0:
            out.append(mov_f32(dreg, base_x_reg))
          elif off == S:
            out.append(add_s_reg(dreg, base_x_reg, R(1, 2)))
            r_s1 = dreg
          elif off == 2 * S:
            out.append(add_s_reg(dreg, base_x_reg, R(1, 3)))
          elif off == 3 * S:
            # Emit y-coords first to naturally cover the 4-cycle latency from r_s1 = base + S!
            assert r_s1 is not None
        # Emit y coords (fills >= 2-4 cycles before computing any 3*S target!)
        for rr, dreg in targets:
          dy = spec.a_row_dy[rr]
          out.append(mov_f32(dreg + 1, R(1, 1)) if dy == 0 else add_s_imm(dreg + 1, R(1, 1), dy))
        for rr, dreg in targets:
          if spec.a_row_dx[rr] - base_x_off == 3 * S:
            assert r_s1 is not None
            out.append(nop(1))  # conservative pad so >= 5 cycles since r_s1 write
            out.append(add_s_reg(dreg, r_s1, R(1, 3)))
        return out

    def _steps(val: int) -> list[int]:
      if val == 0:
        return []
      st: list[int] = []
      rem = val
      while abs(rem) > 511:
        c = 511 if rem > 0 else -512
        st.append(c)
        rem -= c
      st.append(rem)
      return st

    step_lists = [_steps(spec.a_row_dx[rr] - base_x_off) for rr, _ in targets]
    max_s = max((len(s) for s in step_lists), default=1)
    out = []
    cyc = 0
    last_w: dict[int, int] = {}
    for si in range(max(1, max_s)):
      for (_, dreg), sl in zip(targets, step_lists, strict=True):
        if si == 0:
          out.append(mov_f32(dreg, base_x_reg) if not sl else add_s_imm(dreg, base_x_reg, sl[0]))
          last_w[dreg] = cyc
          cyc += 1
        elif si < len(sl):
          # Require 4 intervening cycles (cyc - last_w >= 5) before reading back `dreg`
          need = 5 - (cyc - last_w[dreg])
          if need > 0:
            out.append(nop(need - 1))
            cyc += need
          out.append(add_s_imm(dreg, dreg, sl[si]))
          last_w[dreg] = cyc
          cyc += 1
    # Emit y coords (from constant r1.y = a_base_y + a_row_dy[rr])
    for rr, dreg in targets:
      dy = spec.a_row_dy[rr]
      out.append(mov_f32(dreg + 1, R(1, 1)) if dy == 0 else add_s_imm(dreg + 1, R(1, 1), dy))
    return out

  def _emit_b_coords_into(b0_r: int, b1_r: int) -> list[int]:
    """Compute B0..B3 coords into b0_r..b0_r+1 and B4..B7 coords into b1_r..b1_r+1 (self-destructive isam!)."""
    if wide_b:
      # only r.xy of each of the four registers, which its one 128-bit isam then overwrites
      return [
        shr_b_imm(R(b0_r, 1), R(0, 2), 18),
        _b_x_op(R(b0_r, 0), R(0, 1), kdx[0] // 2),
        _b_x_op(R(b0_r + 1, 0), R(0, 1), kdx[2] // 2),
        _b_x_op(R(b1_r, 0), R(0, 3), kdx[0] // 2),
        _b_x_op(R(b1_r + 1, 0), R(0, 3), kdx[2] // 2),
        nop(1),
        mov_f32(R(b0_r + 1, 1), R(b0_r, 1)),
        mov_f32(R(b1_r, 1), R(b0_r, 1)) if by_diff == 0 else add_s_imm(R(b1_r, 1), R(b0_r, 1), by_diff),
        mov_f32(R(b1_r + 1, 1), R(b0_r, 1)) if by_diff == 0 else add_s_imm(R(b1_r + 1, 1), R(b0_r, 1), by_diff),
      ]
    out = [
      shr_b_imm(R(b0_r, 1), R(0, 2), 18),  # b_y0 (cat2 -> cat1 mov_f32 needs >=6 intervening cycles on a630)
      _b_x_op(R(b0_r, 0), R(0, 1), kdx[0]),
      _b_x_op(R(b0_r, 2), R(0, 1), kdx[1]),
      _b_x_op(R(b0_r + 1, 0), R(0, 1), kdx[2]),
      _b_x_op(R(b0_r + 1, 2), R(0, 1), kdx[3]),
      nop(1),
    ]
    if by_diff == 0:
      out.extend([
        mov_f32(R(b0_r, 3), R(b0_r, 1)), _b_x_op(R(b1_r, 0), R(0, 3), kdx[0]),
        mov_f32(R(b0_r + 1, 1), R(b0_r, 1)), _b_x_op(R(b1_r, 2), R(0, 3), kdx[1]),
        mov_f32(R(b0_r + 1, 3), R(b0_r, 1)), _b_x_op(R(b1_r + 1, 0), R(0, 3), kdx[2]),
        mov_f32(R(b1_r, 1), R(b0_r, 1)), _b_x_op(R(b1_r + 1, 2), R(0, 3), kdx[3]),
        mov_f32(R(b1_r, 3), R(b0_r, 1)),
        mov_f32(R(b1_r + 1, 1), R(b0_r, 1)),
        mov_f32(R(b1_r + 1, 3), R(b0_r, 1)),
      ])
    else:
      out.extend([
        add_s_imm(R(b1_r, 1), R(b0_r, 1), by_diff), _b_x_op(R(b1_r, 0), R(0, 3), kdx[0]),
        mov_f32(R(b0_r, 3), R(b0_r, 1)), _b_x_op(R(b1_r, 2), R(0, 3), kdx[1]),
        mov_f32(R(b0_r + 1, 1), R(b0_r, 1)), _b_x_op(R(b1_r + 1, 0), R(0, 3), kdx[2]),
        mov_f32(R(b0_r + 1, 3), R(b0_r, 1)), _b_x_op(R(b1_r + 1, 2), R(0, 3), kdx[3]),
        mov_f32(R(b1_r, 3), R(b1_r, 1)),
        mov_f32(R(b1_r + 1, 1), R(b1_r, 1)),
        mov_f32(R(b1_r + 1, 3), R(b1_r, 1)),
      ])
    return out

  def _b_burst(b0_r: int, b1_r: int) -> list[int]:
    """The isams for `_emit_b_coords_into`'s coordinates."""
    if wide_b:
      return [isam_u32(R(r), R(r), spec.tex_b) for r in (b0_r, b0_r + 1, b1_r, b1_r + 1)]
    return [isam_f16(2 * R(b_r) + 4 * kk, R(b_r + kk // 2, (kk % 2) * 2), spec.tex_b) for b_r in (b0_r, b1_r) for kk in range(4)]

  if isinstance(wave, _RowConst):
    _row_loop(asm, spec, wave, R(acc_lo_hr, 0))
  elif wave is not None:
    _wave_loop(asm, spec, wave, R(acc_lo_hr, 0))

  elif loop_regs is not None:
    t0, t1 = R(1, 0), R(1, 2)  # r1.y is A's y, r1.z B's
    asm.emit(nop(3), shl_b_imm(t0, R(1, 1), 16), shl_b_imm(t1, R(1, 2), 16), nop(4))
    asm.emit(or_b_reg(R(0, 0), R(0, 0), t0), or_b_reg(R(0, 1), R(0, 1), t1), or_b_reg(R(0, 3), R(0, 3), t1))
    if loop_rows is not None and loop_rows[1] is not None:
      asm.emit(mov_imm_s32(R(1, 1), loop_rows[1]))
    for i in range(loop_regs.acc, loop_regs.acc + 8 * u_m, 4):
      asm.emit(mov_f16_imm0(i) | (3 << 40))
    _emit_loop(asm, spec, loop_regs)
  elif swp_mode is not None:
    # === SOFTWARE-PIPELINED 8x8 / 4x8 INNER LOOP (zero (ss), overlapped isam + MADs, 288 GF!) ===
    b0_r, b1_r, a_r = (10, 12, 14) if is_8x8 else (6, 8, 10)
    by1_reg = R(1, 2) if swp_mode == "lin_r1w" else R(1, 3)

    def _ay(dreg: int, rr: int) -> int:
      dy = spec.a_row_dy[rr]
      return mov_f32(dreg, R(1, 1)) if dy == 0 else add_s_imm(dreg, R(1, 1), dy)

    def _ac_imm(dreg: int, rr: int, base_reg: int = R(0, 0), base_off: int = 0) -> list[int]:
      dx = spec.a_row_dx[rr] - base_off
      return [mov_f32(dreg, base_reg) if dx == 0 else add_s_imm(dreg, base_reg, dx), _ay(dreg + 1, rr)]

    # B's reads come in `b_steps` per side and iteration: one texel each, or two with wide_b
    b_steps = 2 if wide_b else 4

    def _b_coords(i: int) -> list[int]:
      br_lo, br_hi = (R(b0_r + i), R(b1_r + i)) if wide_b else (R(b0_r + (i // 2), (i % 2) * 2), R(b1_r + (i // 2), (i % 2) * 2))
      dx = kdx[2 * i] // 2 if wide_b else kdx[i]
      return [_b_x_op(br_lo, R(0, 1), dx), mov_f32(br_lo + 1, R(1, 2)), _b_x_op(br_hi, R(0, 3), dx), mov_f32(br_hi + 1, by1_reg)]

    def _b_reads(i: int) -> list[int]:
      if wide_b:
        return [isam_u32(R(b0_r + i), R(b0_r + i), spec.tex_b), isam_u32(R(b1_r + i), R(b1_r + i), spec.tex_b)]
      return [
        isam_f16(R(b_lo_hr + i, 0), R(b0_r + (i // 2), (i % 2) * 2), spec.tex_b),
        isam_f16(R(b_hi_hr + i, 0), R(b1_r + (i // 2), (i % 2) * 2), spec.tex_b),
      ]

    # Prologue prime for k = 0: B0..7 into b0_r..b1_r+1, A0..min(4,u_m)-1 into a_r..a_r+1
    n_prime_a = min(4, u_m)
    for i in range(b_steps):
      asm.emit(*_b_coords(i))
    if swp_mode == "lin_r1w":
      asm.emit(
        mov_f32(R(a_r, 0), R(0, 0)),
        _ay(R(a_r, 1), 0),
        add_s_reg(R(a_r, 2), R(0, 0), R(1, 3)),
        _ay(R(a_r, 3), 1),
        nop(3),
        add_s_reg(R(a_r + 1, 0), R(a_r, 2), R(1, 3)),
        _ay(R(a_r + 1, 1), 2),
      )
      if n_prime_a == 4:
        asm.emit(nop(3), add_s_reg(R(a_r + 1, 2), R(a_r + 1, 0), R(1, 3)), _ay(R(a_r + 1, 3), 3))
    else:
      for dr in range(n_prime_a):
        asm.emit(*_ac_imm(R(a_r + (dr // 2), (dr % 2) * 2), dr))
    asm.emit(nop(3))
    for i in range(b_steps):
      asm.emit(*_b_reads(i))
    for dr in range(n_prime_a):
      asm.emit(isam_f16(R(a_hr + dr, 0), R(a_r + (dr // 2), (dr % 2) * 2), spec.tex_a))
    asm.emit(add_s_imm(R(0, 1), R(0, 1), b_dk_x), add_s_imm(R(0, 3), R(0, 3), b_dk_x))
    if not is_8x8:
      asm.emit(add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x))
    asm.emit(nop(3))

    loop_start = len(asm.code)
    if is_8x8:
      # Phase 1: rows 0..3 (dr outer, kk inner) -> pipeline A4, A5, A6, A7!
      hi_prep: list[int] = []
      if swp_mode == "hi_base":
        rem = spec.a_row_dx[4]
        first_st = True
        while abs(rem) > 511:
          c = 511 if rem > 0 else -512
          hi_prep.append(add_s_imm(R(1, 0), R(0, 0) if first_st else R(1, 0), c))
          hi_prep.append(nop(3))
          rem -= c
          first_st = False
        hi_prep.append(add_s_imm(R(1, 0), R(0, 0) if first_st else R(1, 0), rem))

      first = True
      for dr in range(4):
        for kk in range(4):
          asm.emit(mad_f16_rpt3(R(acc_lo_hr + dr, 0), R(a_hr + dr, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr + dr, 0), sy=first))
          first = False
          if swp_mode == "lin_r1w" and dr == 0:
            # Step r1.x = r0.x + S -> 2*S -> 3*S -> 4*S cleanly with 8-cycle spacing (ZERO nops!)
            asm.emit(add_s_reg(R(1, 0), R(0, 0) if kk == 0 else R(1, 0), R(1, 3)))
          asm.emit(mad_f16_rpt3(R(acc_hi_hr + dr, 0), R(a_hr + dr, kk), R(b_hi_hr + kk, 0), R(acc_hi_hr + dr, 0)))
          if swp_mode == "hi_base" and dr == 0 and kk == 1:
            asm.emit(*hi_prep)
          if dr >= 1 and kk == 0:
            prev = dr - 1
            asm.emit(isam_f16(R(a_hr + prev, 0), R(a_r + (prev // 2), (prev % 2) * 2), spec.tex_a))
        adst = R(a_r + (dr // 2), (dr % 2) * 2)
        if swp_mode == "lin_r1w":
          asm.emit(mov_f32(adst, R(1, 0)), _ay(adst + 1, 4 + dr))
          if dr < 3:
            asm.emit(add_s_reg(R(1, 0), R(1, 0), R(1, 3)))
        elif swp_mode == "hi_base":
          asm.emit(*_ac_imm(adst, 4 + dr, R(1, 0), spec.a_row_dx[4]))
        else:
          asm.emit(*_ac_imm(adst, 4 + dr))
      asm.emit(
        add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x),
        nop(4),
        isam_f16(R(a_hr + 3, 0), R(a_r + 1, 2), spec.tex_a),
      )

      # Phase 2: rows 4..7 (kk outer, dr inner) -> pipeline B0..7(k+1) and A0..3(k+1)!
      first = True
      for kk in range(4):
        for dr in range(4):
          rr = 4 + dr
          asm.emit(mad_f16_rpt3(R(acc_lo_hr + rr, 0), R(a_hr + dr, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr + rr, 0), sy=first))
          first = False
          asm.emit(mad_f16_rpt3(R(acc_hi_hr + rr, 0), R(a_hr + dr, kk), R(b_hi_hr + kk, 0), R(acc_hi_hr + rr, 0)))
          if dr == 0 and (kk == 2 if wide_b else kk >= 1):
            asm.emit(*_b_reads(0 if wide_b else kk - 1))
          if kk == 3:
            if swp_mode == "lin_r1w":
              if dr == 0:
                asm.emit(mov_f32(R(a_r, 0), R(0, 0)), _ay(R(a_r, 1), 0), cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1))
              elif dr == 1:
                asm.emit(
                  isam_f16(R(a_hr + 0, 0), R(a_r, 0), spec.tex_a),
                  add_s_reg(R(a_r, 2), R(0, 0), R(1, 3)),
                  _ay(R(a_r, 3), 1),
                )
              elif dr == 2:
                # Read r14.z BEFORE isam A1 overwrites r14.zw!
                asm.emit(
                  add_s_reg(R(a_r + 1, 0), R(a_r, 2), R(1, 3)),
                  _ay(R(a_r + 1, 1), 2),
                  isam_f16(R(a_hr + 1, 0), R(a_r, 2), spec.tex_a),
                )
              else:
                # Read r15.x BEFORE isam A2 overwrites r15.xy!
                asm.emit(
                  add_s_reg(R(a_r + 1, 2), R(a_r + 1, 0), R(1, 3)),
                  _ay(R(a_r + 1, 3), 3),
                  isam_f16(R(a_hr + 2, 0), R(a_r + 1, 0), spec.tex_a),
                )
            else:
              if dr >= 1:
                pa = dr - 1
                asm.emit(isam_f16(R(a_hr + pa, 0), R(a_r + (pa // 2), (pa % 2) * 2), spec.tex_a))
              if dr < 3:
                asm.emit(*_ac_imm(R(a_r + (dr // 2), (dr % 2) * 2), dr))
              if dr == 0:
                asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1))
        if kk < 3:
          if not wide_b or kk == 1:
            asm.emit(*_b_coords(0 if wide_b else kk))
          if kk == 2:
            asm.emit(and_b_imm(R(1, 0), R(0, 2), 0x3FF))
      asm.emit(*_b_coords(b_steps - 1))
      if swp_mode != "lin_r1w":
        asm.emit(*_ac_imm(R(a_r + 1, 2), 3))
      asm.emit(
        add_s_imm(R(0, 1), R(0, 1), b_dk_x),
        add_s_imm(R(0, 3), R(0, 3), b_dk_x),
        nop(2),
        *_b_reads(b_steps - 1),
        isam_f16(R(a_hr + 3, 0), R(a_r + 1, 2), spec.tex_a),
      )
      asm.emit(br_not_p0(loop_start - len(asm.code)))
    else:
      # 4x8 / 3x8 SWP: 1 phase (kk outer, dr inner) -> pipeline B0..7(k+1) and A0..u_m-1(k+1)!
      first = True
      last_dr = u_m - 1
      for kk in range(4):
        for dr in range(u_m):
          asm.emit(mad_f16_rpt3(R(acc_lo_hr + dr, 0), R(a_hr + dr, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr + dr, 0), sy=first))
          first = False
          asm.emit(mad_f16_rpt3(R(acc_hi_hr + dr, 0), R(a_hr + dr, kk), R(b_hi_hr + kk, 0), R(acc_hi_hr + dr, 0)))
          if dr == 0 and (kk == 2 if wide_b else kk >= 1):
            asm.emit(*_b_reads(0 if wide_b else kk - 1))
          if kk == 3:
            if swp_mode == "lin_r1w":
              if dr == 0:
                asm.emit(mov_f32(R(a_r, 0), R(0, 0)), _ay(R(a_r, 1), 0), cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1))
              elif dr == 1:
                asm.emit(
                  isam_f16(R(a_hr + 0, 0), R(a_r, 0), spec.tex_a),
                  add_s_reg(R(a_r, 2), R(0, 0), R(1, 3)),
                  _ay(R(a_r, 3), 1),
                )
              elif dr == 2:
                asm.emit(
                  add_s_reg(R(a_r + 1, 0), R(a_r, 2), R(1, 3)),
                  _ay(R(a_r + 1, 1), 2),
                  isam_f16(R(a_hr + 1, 0), R(a_r, 2), spec.tex_a),
                )
              else:
                asm.emit(
                  add_s_reg(R(a_r + 1, 2), R(a_r + 1, 0), R(1, 3)),
                  _ay(R(a_r + 1, 3), 3),
                  isam_f16(R(a_hr + 2, 0), R(a_r + 1, 0), spec.tex_a),
                )
            else:
              if dr >= 1:
                pa = dr - 1
                asm.emit(isam_f16(R(a_hr + pa, 0), R(a_r + (pa // 2), (pa % 2) * 2), spec.tex_a))
              if dr < last_dr:
                asm.emit(*_ac_imm(R(a_r + (dr // 2), (dr % 2) * 2), dr))
              if dr == 0:
                asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1))
        if kk < 3:
          if not wide_b or kk == 1:
            asm.emit(*_b_coords(0 if wide_b else kk))
          if kk == 2:
            asm.emit(and_b_imm(R(1, 0), R(0, 2), 0x3FF))
      asm.emit(*_b_coords(b_steps - 1))
      last_a_crd = R(a_r + (last_dr // 2), (last_dr % 2) * 2)
      if swp_mode != "lin_r1w":
        asm.emit(*_ac_imm(last_a_crd, last_dr))
      asm.emit(
        add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x),
        add_s_imm(R(0, 1), R(0, 1), b_dk_x),
        add_s_imm(R(0, 3), R(0, 3), b_dk_x),
        nop(2),
        *_b_reads(b_steps - 1),
        isam_f16(R(a_hr + last_dr, 0), last_a_crd, spec.tex_a),
      )
      asm.emit(br_not_p0(loop_start - len(asm.code)))
    # Drain last-iter clamped prefetches before epilogue touches b0_r..a_r+1
    asm.emit(nop(0, sy=True))
  elif is_8x8:
    loop_start = len(asm.code)
    # === 8x8 ZERO-(ss) SELF-DESTRUCTIVE BURST (eff=16, fregs=16, hregs=32, 3 waves/SP, 2 (sy)) ===
    # Self-destructive isam: r10..11 -> B0..B3 (hr20..23), r12..13 -> B4..B7 (hr24..27), r14..15 -> A0..A3 (hr28..31)
    # ZERO (ss) stalls in the entire loop!
    asm.emit(*_emit_b_coords_into(10, 12))
    asm.emit(*_emit_a_coords_into(R(0, 0), 0, [(0, R(14, 0)), (1, R(14, 2)), (2, R(15, 0)), (3, R(15, 2))]))
    asm.emit(
      # All 12 isams in one unbroken burst (ZERO (ss) stalls! >=8 insns already separate B/A coord writes from isam)
      *_b_burst(10, 12),
      isam_f16(R(a_hr + 0, 0), R(14, 0), spec.tex_a),
      isam_f16(R(a_hr + 1, 0), R(14, 2), spec.tex_a),
      isam_f16(R(a_hr + 2, 0), R(15, 0), spec.tex_a),
      isam_f16(R(a_hr + 3, 0), R(15, 2), spec.tex_a),
    )

    # Pre-check if rows 4..7 have dx > 511: if so, precompute r1.x = r0.x + dx[4] during rows (0,1)
    # so A4..A7 are single-cycle adds from r1.x!
    use_hi_base = (a_lin_stride is not None) or (
      any(abs(spec.a_row_dx[rr]) > 511 for rr in range(4, 8))
      and all(-512 <= spec.a_row_dx[rr] - spec.a_row_dx[4] <= 511 for rr in range(4, 8))
    )
    hi_base_prep: list[int] = []
    if a_lin_stride is not None:
      # r1.w holds 2*S -> r1.x = r0.x + 4*S in just 2 adds!
      hi_base_prep = [add_s_reg(R(1, 0), R(0, 0), R(1, 3)), nop(3), add_s_reg(R(1, 0), R(1, 0), R(1, 3))]
    elif use_hi_base:
      rem = spec.a_row_dx[4]
      first_st = True
      while abs(rem) > 511:
        c = 511 if rem > 0 else -512
        hi_base_prep.append(add_s_imm(R(1, 0), R(0, 0) if first_st else R(1, 0), c))
        hi_base_prep.append(nop(3))
        rem -= c
        first_st = False
      hi_base_prep.append(add_s_imm(R(1, 0), R(0, 0) if first_st else R(1, 0), rem))

    a_hi_reg = R(1, 0) if use_hi_base else R(0, 0)
    a_hi_off = spec.a_row_dx[4] if use_hi_base else 0
    a45_insns = _emit_a_coords_into(a_hi_reg, a_hi_off, [(4, R(14, 0)), (5, R(14, 2))])
    a67_off = (6 * a_lin_stride) if a_lin_stride is not None else a_hi_off
    a67_insns = _emit_a_coords_into(a_hi_reg, a67_off, [(6, R(15, 0)), (7, R(15, 2))])

    # 32 (rpt3)mad.f16 for rows 0..3 with ONE (sy):
    #   - Rows (0,1) first -> r14 (A0, A1) dies after pair 0 -> compute & issue A4, A5 into r14 during rows (2,3)!
    #   - Rows (2,3) finish -> r15 (A2, A3) dies -> compute & issue A6, A7 into r15!
    first = True
    for pair in (0, 2):
      for kk in range(4):
        for dr in (pair, pair + 1):
          asm.emit(mad_f16_rpt3(R(acc_lo_hr + dr, 0), R(a_hr + dr, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr + dr, 0), sy=first))
          first = False
          asm.emit(mad_f16_rpt3(R(acc_hi_hr + dr, 0), R(a_hr + dr, kk), R(b_hi_hr + kk, 0), R(acc_hi_hr + dr, 0)))
          if use_hi_base and pair == 0 and kk == 1 and dr == 0:
            asm.emit(*hi_base_prep)
          elif pair == 2 and kk == 0 and dr == 2:
            # r14 (A0, A1) is 100% dead -> compute A4, A5 coords directly into r14!
            asm.emit(*a45_insns)
          elif a_lin_stride is not None and pair == 2 and kk == 1 and dr == 2:
            # Advance r1.x from r0.x + 4*S to r0.x + 6*S for A6, A7!
            asm.emit(add_s_reg(R(1, 0), R(1, 0), R(1, 3)))
          elif pair == 2 and kk == 2 and dr == 2:
            # >= 8 ALU cycles since a45_insns -> issue A4, A5 into r14 (hr28..29) overlapped with remaining rows 2..3!
            asm.emit(isam_f16(R(a_hr + 0, 0), R(14, 0), spec.tex_a), isam_f16(R(a_hr + 1, 0), R(14, 2), spec.tex_a))
    # r15 (A2, A3) is now 100% dead -> compute A6, A7 coords directly into r15 and issue!
    asm.emit(*a67_insns)
    asm.emit(
      nop(5),
      isam_f16(R(a_hr + 2, 0), R(15, 0), spec.tex_a),
      isam_f16(R(a_hr + 3, 0), R(15, 2), spec.tex_a),
    )

    # 32 (rpt3)mad.f16 for rows 4..7 with ONE (sy) + loop counter update!
    first = True
    for pair in (0, 2):
      for kk in range(4):
        for dr in (pair, pair + 1):
          rr = 4 + dr
          asm.emit(mad_f16_rpt3(R(acc_lo_hr + rr, 0), R(a_hr + dr, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr + rr, 0), sy=first))
          first = False
          asm.emit(mad_f16_rpt3(R(acc_hi_hr + rr, 0), R(a_hr + dr, kk), R(b_hi_hr + kk, 0), R(acc_hi_hr + rr, 0)))
          if pair == 2 and kk == 0 and dr == 2:
            asm.emit(
              and_b_imm(R(1, 0), R(0, 2), 0x3FF),
              add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x),
              add_s_imm(R(0, 1), R(0, 1), b_dk_x),
              add_s_imm(R(0, 3), R(0, 3), b_dk_x),
            )
          elif pair == 2 and kk == 2 and dr == 2:
            asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1))
    asm.emit(br_not_p0(loop_start - len(asm.code)))

  elif is_4x4:
    loop_start = len(asm.code)
    # === 4x4 ZERO-(ss) SELF-DESTRUCTIVE BURST (eff=10, 4 WAVES/SP, 8 ISAMS/ITER, 1 SINGLE (sy)!) ===
    # r4..5 -> B0..B3 (hr8..11), r6..7 -> A0..A3 (hr12..15)
    asm.emit(
      shr_b_imm(R(4, 1), R(0, 2), 18),  # b_y0 (cat2 -> cat1 mov_f32 needs >=6 intervening cycles on a630)
      _b_x_op(R(4, 0), R(0, 1), kdx[0]),
      _b_x_op(R(4, 2), R(0, 1), kdx[1]),
      _b_x_op(R(5, 0), R(0, 1), kdx[2]),
      _b_x_op(R(5, 2), R(0, 1), kdx[3]),
      nop(1),
      mov_f32(R(4, 3), R(4, 1)),
      mov_f32(R(5, 1), R(4, 1)),
      mov_f32(R(5, 3), R(4, 1)),
    )
    asm.emit(*_emit_a_coords_into(R(0, 0), 0, [(0, R(6, 0)), (1, R(6, 2)), (2, R(7, 0)), (3, R(7, 2))]))
    asm.emit(
      nop(3),
      isam_f16(R(b_lo_hr + 0, 0), R(4, 0), spec.tex_b),
      isam_f16(R(b_lo_hr + 1, 0), R(4, 2), spec.tex_b),
      isam_f16(R(b_lo_hr + 2, 0), R(5, 0), spec.tex_b),
      isam_f16(R(b_lo_hr + 3, 0), R(5, 2), spec.tex_b),
      isam_f16(R(a_hr + 0, 0), R(6, 0), spec.tex_a),
      isam_f16(R(a_hr + 1, 0), R(6, 2), spec.tex_a),
      isam_f16(R(a_hr + 2, 0), R(7, 0), spec.tex_a),
      isam_f16(R(a_hr + 3, 0), R(7, 2), spec.tex_a),
    )
    # 16 (rpt3)mad.f16 with ONE SINGLE (sy)!
    first = True
    for kk in range(4):
      for dr in range(4):
        asm.emit(mad_f16_rpt3(R(acc_lo_hr + dr, 0), R(a_hr + dr, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr + dr, 0), sy=first))
        first = False
        if kk == 1 and dr == 3:
          asm.emit(
            and_b_imm(R(1, 0), R(0, 2), 0x3FF),
            add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x),
            add_s_imm(R(0, 1), R(0, 1), spec.b_dk_x),
          )
        elif kk == 2 and dr == 3:
          asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1))
    asm.emit(br_not_p0(loop_start - len(asm.code)))

  elif is_1x4:
    loop_start = len(asm.code)
    if unroll_1x4:
      # === 1x4 2x K-UNROLLED B=1 GEMV (10 isam_f16 in 1 burst -> 1 (sy) -> 8 (rpt3)mad.f16!) ===
      if wide_b:
        dx = [kdx[0] // 2, kdx[2] // 2, kdx[0] // 2 + b_dk_x, kdx[2] // 2 + b_dk_x]
        asm.emit(
          shr_b_imm(R(4, 1), R(0, 2), 18),  # b_y0
          *(_b_x_op(R(4 + i, 0), R(0, 1), d) for i, d in enumerate(dx)),
          mov_f32(R(8, 0), R(0, 0)),
          mov_f32(R(8, 1), R(1, 1)),
          add_s_imm(R(8, 2), R(0, 0), spec.a_dk_x),
          mov_f32(R(8, 3), R(1, 1)),
          *(mov_f32(R(r, 1), R(4, 1)) for r in (5, 6, 7)),
          nop(5),
          *(isam_u32(R(r), R(r), spec.tex_b) for r in range(4, 8)),
          isam_f16(R(a_hr + 0, 0), R(8, 0), spec.tex_a),
          isam_f16(R(a_hr + 1, 0), R(8, 2), spec.tex_a),
          and_b_imm(R(1, 0), R(0, 2), 0x3FF),
          add_s_imm(R(0, 0), R(0, 0), 2 * spec.a_dk_x),
          add_s_imm(R(0, 1), R(0, 1), 2 * b_dk_x),
        )
      else:
        asm.emit(
          shr_b_imm(R(4, 1), R(0, 2), 18),  # b_y0
          _b_x_op(R(4, 0), R(0, 1), kdx[0]),
          _b_x_op(R(4, 2), R(0, 1), kdx[1]),
          _b_x_op(R(5, 0), R(0, 1), kdx[2]),
          _b_x_op(R(5, 2), R(0, 1), kdx[3]),
          _b_x_op(R(6, 0), R(0, 1), kdx[0] + spec.b_dk_x),
          _b_x_op(R(6, 2), R(0, 1), kdx[1] + spec.b_dk_x),
          _b_x_op(R(7, 0), R(0, 1), kdx[2] + spec.b_dk_x),
          _b_x_op(R(7, 2), R(0, 1), kdx[3] + spec.b_dk_x),
          mov_f32(R(4, 3), R(4, 1)),
          mov_f32(R(5, 1), R(4, 1)),
          mov_f32(R(5, 3), R(4, 1)),
          mov_f32(R(6, 1), R(4, 1)),
          mov_f32(R(6, 3), R(4, 1)),
          mov_f32(R(7, 1), R(4, 1)),
          mov_f32(R(7, 3), R(4, 1)),
          mov_f32(R(8, 0), R(0, 0)),
          mov_f32(R(8, 1), R(1, 1)),
          add_s_imm(R(8, 2), R(0, 0), spec.a_dk_x),
          mov_f32(R(8, 3), R(1, 1)),
          nop(3),
          isam_f16(R(b_lo_hr + 0, 0), R(4, 0), spec.tex_b),
          isam_f16(R(b_lo_hr + 1, 0), R(4, 2), spec.tex_b),
          isam_f16(R(b_lo_hr + 2, 0), R(5, 0), spec.tex_b),
          isam_f16(R(b_lo_hr + 3, 0), R(5, 2), spec.tex_b),
          isam_f16(R(b_hi_hr + 0, 0), R(6, 0), spec.tex_b),
          isam_f16(R(b_hi_hr + 1, 0), R(6, 2), spec.tex_b),
          isam_f16(R(b_hi_hr + 2, 0), R(7, 0), spec.tex_b),
          isam_f16(R(b_hi_hr + 3, 0), R(7, 2), spec.tex_b),
          isam_f16(R(a_hr + 0, 0), R(8, 0), spec.tex_a),
          isam_f16(R(a_hr + 1, 0), R(8, 2), spec.tex_a),
          and_b_imm(R(1, 0), R(0, 2), 0x3FF),
          add_s_imm(R(0, 0), R(0, 0), 2 * spec.a_dk_x),
          add_s_imm(R(0, 1), R(0, 1), 2 * spec.b_dk_x),
        )
      if spec.dot_mode:
        # 1x4 dot-product 2x K-unroll: 4 distinct half4 partial dots hr4..hr7 (ZERO nops between MADs!)
        for j in range(4):
          asm.emit(mad_f16_vec4(R(acc_lo_hr + j, 0), R(a_hr + 0, 0), R(b_lo_hr + j, 0), R(acc_lo_hr + j, 0), sy=(j == 0)))
        for j in range(4):
          asm.emit(mad_f16_vec4(R(acc_lo_hr + j, 0), R(a_hr + 1, 0), R(b_hi_hr + j, 0), R(acc_lo_hr + j, 0)))
        asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1), nop(3))
        asm.emit(br_not_p0(loop_start - len(asm.code)))
        # Horizontal sum hr4..hr7 -> hr4.xyzw!
        asm.emit(nop(3))
        for j in range(4):
          asm.emit(add_f16(R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 1)))
        for j in range(4):
          asm.emit(add_f16(R(acc_lo_hr + j, 2), R(acc_lo_hr + j, 2), R(acc_lo_hr + j, 3)))
        asm.emit(nop(3))
        for j in range(4):
          asm.emit(add_f16(R(acc_lo_hr, j), R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 2)))
        asm.emit(nop(3))
      else:
        # Dual-accumulator 2x K-unroll: a0*b_lo -> hr4, a1*b_hi -> hr5 (ZERO nops between MADs!)
        for kk in range(4):
          asm.emit(
            mad_f16_rpt3(R(acc_lo_hr, 0), R(a_hr + 0, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr, 0), sy=(kk == 0)),
            mad_f16_rpt3(R(acc_lo_hr + 1, 0), R(a_hr + 1, kk), R(b_hi_hr + kk, 0), R(acc_lo_hr + 1, 0)),
          )
        asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1), nop(3))
        asm.emit(br_not_p0(loop_start - len(asm.code)))
        asm.emit(nop(3), add_f16_rpt3(R(acc_lo_hr, 0), R(acc_lo_hr, 0), R(acc_lo_hr + 1, 0)), nop(3))
    else:
      asm.emit(
        shr_b_imm(R(4, 1), R(0, 2), 18),  # cat2 -> cat1 mov_f32 needs >=6 intervening cycles on a630
        _b_x_op(R(4, 0), R(0, 1), kdx[0]),
        _b_x_op(R(4, 2), R(0, 1), kdx[1]),
        _b_x_op(R(5, 0), R(0, 1), kdx[2]),
        _b_x_op(R(5, 2), R(0, 1), kdx[3]),
        mov_f32(R(8, 0), R(0, 0)),
        mov_f32(R(8, 1), R(1, 1)),
        mov_f32(R(4, 3), R(4, 1)),
        mov_f32(R(5, 1), R(4, 1)),
        mov_f32(R(5, 3), R(4, 1)),
        nop(3),
        isam_f16(R(b_lo_hr + 0, 0), R(4, 0), spec.tex_b),
        isam_f16(R(b_lo_hr + 1, 0), R(4, 2), spec.tex_b),
        isam_f16(R(b_lo_hr + 2, 0), R(5, 0), spec.tex_b),
        isam_f16(R(b_lo_hr + 3, 0), R(5, 2), spec.tex_b),
        isam_f16(R(a_hr + 0, 0), R(8, 0), spec.tex_a),
        and_b_imm(R(1, 0), R(0, 2), 0x3FF),
        add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x),
        add_s_imm(R(0, 1), R(0, 1), spec.b_dk_x),
      )
      if spec.dot_mode:
        for j in range(4):
          asm.emit(mad_f16_vec4(R(acc_lo_hr + j, 0), R(a_hr + 0, 0), R(b_lo_hr + j, 0), R(acc_lo_hr + j, 0), sy=(j == 0)))
        asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1), nop(3))
        asm.emit(br_not_p0(loop_start - len(asm.code)))
        asm.emit(nop(3))
        for j in range(4):
          asm.emit(add_f16(R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 1)))
        for j in range(4):
          asm.emit(add_f16(R(acc_lo_hr + j, 2), R(acc_lo_hr + j, 2), R(acc_lo_hr + j, 3)))
        asm.emit(nop(3))
        for j in range(4):
          asm.emit(add_f16(R(acc_lo_hr, j), R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 2)))
        asm.emit(nop(3))
      else:
        for kk in range(4):
          asm.emit(
            mad_f16_rpt3(R(acc_lo_hr, 0), R(a_hr + 0, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr, 0), sy=(kk == 0)),
            nop(2) if kk < 3 else cmps_eq_imm(R(1, 0), 0),
          )
        asm.emit(add_s_imm(R(0, 2), R(0, 2), -1), nop(3))
        asm.emit(br_not_p0(loop_start - len(asm.code)))

  elif is_1x8:
    loop_start = len(asm.code)
    # === 1x8 B=1 GEMV (9 isam_f16 in 1 burst -> 1 (sy) -> 8 (rpt3)mad.f16, A reused 2x!) ===
    b0_r, b1_r, a_r = (6, 8, 10) if spec.dot_mode else (4, 6, 8)
    asm.emit(*_emit_b_coords_into(b0_r, b1_r))
    asm.emit(
      mov_f32(R(a_r, 0), R(0, 0)),
      mov_f32(R(a_r, 1), R(1, 1)),
      nop(3),
      *_b_burst(b0_r, b1_r),
      isam_f16(R(a_hr + 0, 0), R(a_r, 0), spec.tex_a),
      and_b_imm(R(1, 0), R(0, 2), 0x3FF),
      add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x),
      add_s_imm(R(0, 1), R(0, 1), b_dk_x),
      add_s_imm(R(0, 3), R(0, 3), b_dk_x),
    )
    if spec.dot_mode:
      for j in range(4):
        asm.emit(mad_f16_vec4(R(acc_lo_hr + j, 0), R(a_hr + 0, 0), R(b_lo_hr + j, 0), R(acc_lo_hr + j, 0), sy=(j == 0)))
      for j in range(4):
        asm.emit(mad_f16_vec4(R(acc_lo_hr + 4 + j, 0), R(a_hr + 0, 0), R(b_hi_hr + j, 0), R(acc_lo_hr + 4 + j, 0)))
      asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1), nop(3))
      asm.emit(br_not_p0(loop_start - len(asm.code)))
      # Horizontal sum hr4..hr7 -> hr4.xyzw, hr8..hr11 -> hr5.xyzw!
      asm.emit(nop(3))
      for j in range(8):
        asm.emit(add_f16(R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 1)))
      for j in range(8):
        asm.emit(add_f16(R(acc_lo_hr + j, 2), R(acc_lo_hr + j, 2), R(acc_lo_hr + j, 3)))
      asm.emit(nop(3))
      for j in range(4):
        asm.emit(add_f16(R(acc_lo_hr, j), R(acc_lo_hr + j, 0), R(acc_lo_hr + j, 2)))
      for j in range(4):
        asm.emit(add_f16(R(acc_hi_hr, j), R(acc_lo_hr + 4 + j, 0), R(acc_lo_hr + 4 + j, 2)))
      asm.emit(nop(3))
    else:
      for kk in range(4):
        asm.emit(
          mad_f16_rpt3(R(acc_lo_hr, 0), R(a_hr + 0, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr, 0), sy=(kk == 0)),
          mad_f16_rpt3(R(acc_hi_hr, 0), R(a_hr + 0, kk), R(b_hi_hr + kk, 0), R(acc_hi_hr, 0)),
        )
      asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1), nop(3))
      asm.emit(br_not_p0(loop_start - len(asm.code)))

  else:
    loop_start = len(asm.code)
    # === 4x8 / 3x8 ZERO-(ss) SELF-DESTRUCTIVE BURST (eff=12, fregs=12, hregs=24, 4 WAVES/SP, 1 SINGLE (sy)!) ===
    # r6..7 -> B0..B3 (hr12..15), r8..9 -> B4..B7 (hr16..19), r10..11 -> A0..u_m-1 (hr20..23)
    asm.emit(*_emit_b_coords_into(6, 8))
    asm.emit(*_emit_a_coords_into(R(0, 0), 0, [(rr, R(10 + (rr // 2), (rr % 2) * 2)) for rr in range(u_m)]))
    asm.emit(
      # All B + A isams in one unbroken burst (ZERO (ss) stalls! >=6 insns already separate B/A coord writes from isam)
      *_b_burst(6, 8),
    )
    for dr in range(u_m):
      asm.emit(isam_f16(R(a_hr + dr, 0), R(10 + (dr // 2), (dr % 2) * 2), spec.tex_a))
    # 32 (4x8) or 24 (3x8) (rpt3)mad.f16 with ONE SINGLE (sy)!!
    first = True
    if is_3x8:
      for kk in range(4):
        for dr in range(3):
          asm.emit(mad_f16_rpt3(R(acc_lo_hr + dr, 0), R(a_hr + dr, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr + dr, 0), sy=first))
          first = False
          asm.emit(mad_f16_rpt3(R(acc_hi_hr + dr, 0), R(a_hr + dr, kk), R(b_hi_hr + kk, 0), R(acc_hi_hr + dr, 0)))
          if kk == 2 and dr == 1:
            asm.emit(
              and_b_imm(R(1, 0), R(0, 2), 0x3FF),
              add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x),
              add_s_imm(R(0, 1), R(0, 1), b_dk_x),
              add_s_imm(R(0, 3), R(0, 3), b_dk_x),
            )
          elif kk == 3 and dr == 1:
            asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1))
    else:
      for pair in (0, 2):
        for kk in range(4):
          for dr in (pair, pair + 1):
            asm.emit(mad_f16_rpt3(R(acc_lo_hr + dr, 0), R(a_hr + dr, kk), R(b_lo_hr + kk, 0), R(acc_lo_hr + dr, 0), sy=first))
            first = False
            asm.emit(mad_f16_rpt3(R(acc_hi_hr + dr, 0), R(a_hr + dr, kk), R(b_hi_hr + kk, 0), R(acc_hi_hr + dr, 0)))
            if pair == 2 and kk == 0 and dr == 2:
              asm.emit(
                and_b_imm(R(1, 0), R(0, 2), 0x3FF),
                add_s_imm(R(0, 0), R(0, 0), spec.a_dk_x),
                add_s_imm(R(0, 1), R(0, 1), b_dk_x),
                add_s_imm(R(0, 3), R(0, 3), b_dk_x),
              )
            elif pair == 2 and kk == 2 and dr == 2:
              asm.emit(cmps_eq_imm(R(1, 0), 0), add_s_imm(R(0, 2), R(0, 2), -1))
    asm.emit(br_not_p0(loop_start - len(asm.code)))

  # ---- OUTER LOOPS (for 2/3-loop convs) + EPILOGUE ----
  if len(spec.loops) == 1:
    # After 1-loop exits, r0.z had -1 subtracted on last iter -> 0 - 1 borrowed from bit 10!
    # Add +1 back to r0.z to restore exact packed bits [31:10].
    asm.emit(add_s_imm(R(0, 2), R(0, 2), 1), nop(4))
  else:
    b_unit = 2 if wide_b else 1
    k0, ax0, _, bx0 = spec.loops[0]
    k1, ax1, ay1, bx1 = spec.loops[1]
    bx0, bx1 = bx0 // b_unit, bx1 // b_unit
    # Restore r0.z to (k0 - 1) + exact packed bits [31:10] and advance pointers by (mid_step - k0*inner_step)
    asm.add_imm(R(0, 2), R(0, 2), k0, tmp=R(1, 0))
    asm.add_imm(R(0, 0), R(0, 0), ax1 - k0 * ax0, tmp=R(1, 0))
    asm.add_imm(R(0, 1), R(0, 1), bx1 - k0 * bx0, tmp=R(1, 0))
    if not is_4x4:
      asm.add_imm(R(0, 3), R(0, 3), bx1 - k0 * bx0, tmp=R(1, 0))
    if ay1 != 0:
      asm.add_imm(R(1, 1), R(1, 1), ay1, tmp=R(1, 0))
    asm.emit(add_s_imm(R(1, 2), R(1, 2), -1), nop(4), cmps_eq_imm(R(1, 2), 0), nop(4))
    asm.emit(br_not_p0(loop_start - len(asm.code)))
    if len(spec.loops) >= 3:
      _k2, ax2, ay2, bx2 = spec.loops[2]
      bx2 //= b_unit
      asm.emit(mov_imm_s32(R(1, 2), k1))
      asm.add_imm(R(0, 0), R(0, 0), ax2 - k1 * ax1, tmp=R(1, 0))
      asm.add_imm(R(0, 1), R(0, 1), bx2 - k1 * bx1, tmp=R(1, 0))
      if not is_4x4:
        asm.add_imm(R(0, 3), R(0, 3), bx2 - k1 * bx1, tmp=R(1, 0))
      if ay2 - k1 * ay1 != 0:
        asm.add_imm(R(1, 1), R(1, 1), ay2 - k1 * ay1, tmp=R(1, 0))
      asm.emit(add_s_imm(R(1, 3), R(1, 3), -1), nop(4), cmps_eq_imm(R(1, 3), 0), nop(4))
      asm.emit(br_not_p0(loop_start - len(asm.code)))
    asm.emit(nop(4))

  # Reconstruct all 6 IDs in r0.x, r0.y, r0.w (lidx0..2) and r1.x, r1.y, r1.z (gidx0..2)!
  # (r0.z stays packed while we unpack lidx0..2, then r0.z is free!)
  ep_id_regs: dict[str, int] = {
    "lidx0": R(0, 0),
    "lidx1": R(0, 1),
    "lidx2": R(0, 3),
    "gidx0": R(1, 0),
    "gidx1": R(1, 1),
    "gidx2": R(1, 2),
  }
  asm.emit(
    mov_imm_s32(R(0, 0), 0),
    mov_imm_s32(R(0, 1), 0),
    mov_imm_s32(R(0, 3), 0),
    mov_f32(R(1, 0), 0xCF) if "gidx0" in spec.dims else mov_imm_s32(R(1, 0), 0),
    mov_f32(R(1, 1), 0xD0) if "gidx1" in spec.dims else mov_imm_s32(R(1, 1), 0),
    mov_f32(R(1, 2), 0xD1) if "gidx2" in spec.dims else mov_imm_s32(R(1, 2), 0),
    nop(5),
  )
  if cl_abi and "gidx0" in spec.dims:
    asm.emit(add_s_const(R(1, 0), R(1, 0), 0x1C))
  if cl_abi and "gidx1" in spec.dims:
    asm.emit(add_s_const(R(1, 1), R(1, 1), 0x1D))
  if cl_abi and "gidx2" in spec.dims:
    asm.emit(add_s_const(R(1, 2), R(1, 2), 0x1E))
  for lname, sh, mask in lidx_layout:
    dst = ep_id_regs[lname]
    asm.emit(shr_b_imm(dst, R(0, 2), sh), nop(4), and_b_imm(dst, dst, mask))
  asm.emit(nop(4))

  if isinstance(wave, _RowConst) and wave.steps == _ROW_STEPS_12_REGS:
    _row_epilogue_12_regs(asm, spec, R(acc_lo_hr, 0), ep_id_regs, half_tex)
    return _finish(asm), fregs, hregs, 0

  # Free full regs in epilogue: r(ep_base_r) .. r(ep_base_r + 5) = 6 full vec4 regs = 24 scalars!
  # Layout per write_imagef:
  #   r(B+0) = stib output float4 (4 scalars)
  #   r(B+1).xy = stib (ox, oy) coord (stepped incrementally across writes!); r(B+1).zw = temp coord for ep_reads
  #   r(B+2) = converted acc float4
  #   r(B+3), r(B+4), r(B+5) = loaded/cached ep_reads + vec4/scalar scratch temps!
  B = ep_base_r
  out_r = B + 0
  crd_r = B + 1
  acc_f32_r = B + 2

  # ---- SPLIT-K LOCAL-MEMORY REDUCTION (when spec.splitk_lidx is set!) ----
  # Only lk != 0 writes its FP16 accumulators to __local memory -> (jp)bar + fence -> only lk == 0 reduces & writes output!
  shmem_bytes = 0
  br_skip_ep_idx: int | None = None
  if spec.splitk_lidx is not None:
    gk = spec.dims[spec.splitk_lidx]
    lk_reg = ep_id_regs[spec.splitk_lidx]
    other_l = [ln for ln in ("lidx0", "lidx1", "lidx2") if ln in spec.dims and ln != spec.splitk_lidx]
    n_xy = 1
    for ln in other_l:
      n_xy *= spec.dims[ln]
    n_acc = u_m * (u_n // 4)  # 1 (1x4), 2 (1x8), 4 (4x4), 8 (4x8)
    stride_b = n_acc * 8      # 8, 16, 32, 64 bytes per thread!
    stride_sh = stride_b.bit_length() - 1
    slot_stride = max(32, n_xy * stride_b)
    shmem_bytes = max(1024, (gk - 1) * slot_stride)

    # Compute tid_xy in R(B, 0)
    if not other_l:
      asm.emit(mov_imm_s32(R(B, 0), 0))
    else:
      asm.emit(mov_f32(R(B, 0), ep_id_regs[other_l[-1]]))
      for ln in reversed(other_l[:-1]):
        sz_ln = spec.dims[ln]
        asm.emit(nop(5))
        if (sz_ln & (sz_ln - 1)) == 0:
          asm.emit(shl_b_imm(R(B, 0), R(B, 0), sz_ln.bit_length() - 1))
        else:
          asm.emit(mul_u24_imm(R(B, 0), R(B, 0), sz_ln))
        asm.emit(nop(3), add_s_reg(R(B, 0), R(B, 0), ep_id_regs[ln]))
    asm.emit(nop(5))

    # Branch 1: if lk == 0 (p0 == 1), skip local store straight to (jp)bar!
    asm.emit(cmps_eq_imm(lk_reg, 0), nop(4))
    br_skip_st_idx = len(asm.code)
    asm.emit(0)  # placeholder br_p0
    # Compute store byte offset: (lk - 1) * slot_stride + (tid_xy << stride_sh) into R(B, 1)
    # Note: Adreno 630 cat2 -> cat6 (stl/ldl) needs 6 intervening cycles (nop(5))!
    asm.emit(add_s_imm(R(B, 1), lk_reg, -1), nop(3))
    if slot_stride == n_xy * stride_b:
      if n_xy > 1:
        if (n_xy & (n_xy - 1)) == 0:
          asm.emit(shl_b_imm(R(B, 1), R(B, 1), n_xy.bit_length() - 1), nop(3))
        else:
          asm.emit(mul_u24_imm(R(B, 1), R(B, 1), n_xy), nop(3))
      asm.emit(add_s_reg(R(B, 1), R(B, 1), R(B, 0)), nop(3), shl_b_imm(R(B, 1), R(B, 1), stride_sh), nop(5))
    else:
      if (slot_stride & (slot_stride - 1)) == 0:
        asm.emit(shl_b_imm(R(B, 1), R(B, 1), slot_stride.bit_length() - 1), nop(3))
      else:
        asm.emit(mul_u24_imm(R(B, 1), R(B, 1), slot_stride), nop(3))
      asm.emit(shl_b_imm(R(B, 2), R(B, 0), stride_sh), nop(3), add_s_reg(R(B, 1), R(B, 1), R(B, 2)), nop(5))
    if n_acc == 1:
      asm.emit(stl_u32_2(R(B, 1), R(2, 0)))
    else:
      for vi in range(n_acc // 2):
        asm.emit(stl_u32_4(R(B, 1), R(2 + vi, 0)))
        if vi < (n_acc // 2) - 1:
          asm.emit(add_s_imm(R(B, 1), R(B, 1), 16, ss=True), nop(5))
    # Reconverge at (jp)bar + fence! (p0 is still (lk == 0)!)
    asm.code[br_skip_st_idx] = br_p0(len(asm.code) - br_skip_st_idx)
    asm.emit(bar_jp(), nop(0, ss=True), fence_op(), nop(0, ss=True))

    # Branch 2: if lk != 0 (p0 == 0), skip reduction + epilogue straight to (jp)nop + end!
    br_skip_ep_idx = len(asm.code)
    asm.emit(0)  # placeholder br_not_p0

    # lk == 0 reduces k_idx = 1 .. gk - 1 from __local memory directly into hr4..hr(4 + n_acc - 1)!
    asm.emit(shl_b_imm(R(B, 1), R(B, 0), stride_sh), nop(5))
    ldl_base = 0

    def _ldl_offset(i: int) -> int:
      """Slot i's offset for a ldl, which takes up to 4095 bytes. R(B, 1) only moves on when that isn't enough."""
      nonlocal ldl_base
      if (off := i * slot_stride - ldl_base) > 4095:
        asm.add_imm(R(B, 1), R(B, 1), off, tmp=R(B, 2), ss=True)
        asm.emit(nop(5))
        ldl_base, off = ldl_base + off, 0
      return off

    if n_acc == 1:
      # 1x4: burst up to 8 ldl_u32_2 into r(B+2)..r(B+5) -> 1 (ss) -> pairwise tree add into hr4!
      rem_k = gk - 1
      while rem_k > 0:
        chunk = min(8, rem_k)
        for ci in range(chunk):
          dst_r = R(B + 2 + (ci // 2), (ci % 2) * 2)
          off = _ldl_offset(gk - 1 - rem_k + ci)
          asm.emit(ldl_u32_2(dst_r, R(B, 1), off))
        asm.emit(nop(0, ss=True))
        # Pairwise reduce loaded half4s (hr_base .. hr_base + chunk - 1) into hr4 with >=8-cycle spacing!
        hrs = [2 * (B + 2) + ci for ci in range(chunk)]
        while len(hrs) > 1:
          nxt: list[int] = []
          for pi in range(0, len(hrs) - 1, 2):
            asm.emit(add_f16_rpt3(R(hrs[pi], 0), R(hrs[pi], 0), R(hrs[pi + 1], 0)))
            nxt.append(hrs[pi])
          if len(hrs) % 2 == 1:
            nxt.append(hrs[-1])
          if len(nxt) <= 3:
            asm.emit(nop(3))
          hrs = nxt
        asm.emit(add_f16_rpt3(R(acc_lo_hr, 0), R(acc_lo_hr, 0), R(hrs[0], 0)), nop(5))
        rem_k -= chunk
    elif n_acc == 2:
      # 1x8: burst up to 4 ldl_u32_4 into r(B+2)..r(B+5) -> 1 (ss) -> add into hr4, hr5!
      rem_k = gk - 1
      while rem_k > 0:
        chunk = min(4, rem_k)
        for ci in range(chunk):
          off = _ldl_offset(gk - 1 - rem_k + ci)
          asm.emit(ldl_u32_4(R(B + 2 + ci, 0), R(B, 1), off))
        asm.emit(nop(0, ss=True))
        for ci in range(chunk):
          h0 = 2 * (B + 2 + ci)
          asm.emit(
            add_f16_rpt3(R(acc_lo_hr, 0), R(acc_lo_hr, 0), R(h0, 0)),
            add_f16_rpt3(R(acc_hi_hr, 0), R(acc_hi_hr, 0), R(h0 + 1, 0)),
            nop(2),
          )
        rem_k -= chunk
      asm.emit(nop(5))
    else:
      # 4x4 (2 vec4s) or 4x8 (4 vec4s): burst all ldl_u32_4 with immediate byte offsets -> ONE (ss) -> add!
      n_vec4 = n_acc // 2
      for ki in range(gk - 1):
        for vi in range(n_vec4):
          asm.emit(ldl_u32_4(R(B + 2 + vi, 0), R(B, 1), vi * 16))
        asm.emit(nop(0, ss=True))
        h_base = 2 * (B + 2)
        for ai in range(n_acc):
          asm.emit(add_f16_rpt3(R(acc_lo_hr + ai, 0), R(acc_lo_hr + ai, 0), R(h_base + ai, 0)))
        if ki < gk - 2:
          asm.add_imm(R(B, 1), R(B, 1), slot_stride, tmp=R(B, 2))
          asm.emit(nop(5))
      asm.emit(nop(5))

  # Pre-analyze all writes: collect referenced reads, count read reuse across writes,
  # and group writes by their reusable read tuple (e.g. all lo rows sharing bias_lo, then all hi rows sharing bias_hi!)
  wr_meta: list[
    tuple[
      _ImgWrite,
      set[int],
      set[str],
      list[tuple[tuple[str, ...], int]],
      tuple[_VNode, tuple[int, int]] | None,
    ]
  ] = []
  rd_use_count: dict[str, int] = {}
  for wr in spec.writes:
    needed_bufs: set[int] = set()
    needed_reads: set[str] = set()
    for lane_ast in wr.lane_asts:
      _collect_refs(lane_ast, spec.ep_float_defs, needed_bufs, needed_reads)
    vmatch = _match_vec4_write(wr.lane_asts, spec.ep_float_defs, spec.buf_map)
    if vmatch is not None:
      v_normal_rds, v_gathers = _collect_vnode_reads(vmatch[0])
      if len(v_normal_rds) + len(v_gathers) > 3:
        raise ValueError(f"Too many epilogue vec4 read slots per write: {len(v_normal_rds)}+{len(v_gathers)}")
      normal_rds = v_normal_rds
    else:
      v_gathers = []
      if len(needed_reads) > 3:
        raise ValueError(f"Too many epilogue reads per write: {len(needed_reads)}")
      normal_rds = needed_reads
    for rn in normal_rds:
      rd_use_count[rn] = rd_use_count.get(rn, 0) + 1
    wr_meta.append((wr, needed_bufs, normal_rds, v_gathers, vmatch))

  # Sort writes by (shared normal reads, gather read tuple, gather lane, row) so BOTH bias/scale AND
  # 4-row transposed residual gathers stay cached across consecutive writes!
  def _wr_sort_key(
    item: tuple[_ImgWrite, set[int], set[str], list[tuple[tuple[str, ...], int]], Any],
  ) -> tuple[tuple[str, ...], tuple[str, ...], int, int]:
    _, _, rds, vg, vm = item
    shared = tuple(sorted(rn for rn in rds if rd_use_count.get(rn, 0) > 1))
    g_names = vg[0][0] if len(vg) == 1 else ()
    g_lane = vg[0][1] if len(vg) == 1 else 0
    rr_ord = vm[1][0] if vm is not None else 0
    return (shared, g_names, g_lane, rr_ord)

  wr_meta.sort(key=_wr_sort_key)

  def _step_wr_coord(wr: _ImgWrite, prev: _ImgWrite | None, live_vregs: set[int]) -> None:
    ox_dx = _const_diff(wr.x_ast, prev.x_ast, spec.dims) if prev is not None else None
    oy_dy = _const_diff(wr.y_ast, prev.y_ast, spec.dims) if prev is not None else None
    if ox_dx is not None and oy_dy is not None:
      if ox_dx != 0:
        asm.add_imm(R(crd_r, 0), R(crd_r, 0), ox_dx, tmp=R(0, 2))
      if oy_dy != 0:
        asm.add_imm(R(crd_r, 1), R(crd_r, 1), oy_dy, tmp=R(1, 3))
    else:
      free_int_v = [r for r in (B + 0, B + 2, B + 3, B + 4, B + 5) if r not in live_vregs]
      int_temps = [R(0, 2), R(1, 3), R(crd_r, 2), R(crd_r, 3)] + [R(r, c) for r in free_int_v for c in range(4)]
      asm.eval_int(wr.x_ast, R(crd_r, 0), ep_id_regs, int_temps)
      asm.eval_int(wr.y_ast, R(crd_r, 1), ep_id_regs, int_temps)

  def _emit_4_img_coords(rds: list[_ImgRead], live_vregs: set[int]) -> None:
    """Compute up to 4 image read (x, y) coords into B+0.xy, B+0.zw, B+2.xy, B+2.zw incrementally (zero (ss)!)."""
    dsts = [R(B + 0, 0), R(B + 0, 2), R(B + 2, 0), R(B + 2, 2)]
    base_rd = rds[0]
    free_int_v = [r for r in (B + 3, B + 4, B + 5) if r not in live_vregs]
    t0 = [R(0, 2), R(1, 3), R(crd_r, 2), R(crd_r, 3)] + [R(r, c) for r in free_int_v for c in range(4)] + [
      R(B + 2, c) for c in range(4)
    ]
    asm.eval_int(base_rd.x_ast, dsts[0], ep_id_regs, t0)
    asm.eval_int(base_rd.y_ast, dsts[0] + 1, ep_id_regs, t0)
    asm.emit(nop(5))
    for idx in range(1, len(rds)):
      rd = rds[idx]
      dx = _const_diff(rd.x_ast, base_rd.x_ast, spec.dims)
      dy = _const_diff(rd.y_ast, base_rd.y_ast, spec.dims)
      if dx is not None and dy is not None:
        asm.add_imm(dsts[idx], dsts[0], dx, tmp=R(0, 2))
        asm.add_imm(dsts[idx] + 1, dsts[0] + 1, dy, tmp=R(1, 3))
      else:
        ti = [R(0, 2), R(1, 3), R(crd_r, 2), R(crd_r, 3)] + [R(r, c) for r in free_int_v for c in range(4)]
        asm.eval_int(rd.x_ast, dsts[idx], ep_id_regs, ti)
        asm.eval_int(rd.y_ast, dsts[idx] + 1, ep_id_regs, ti)
    asm.emit(nop(5))

  # Fast path A: cached `isam_f16` `rd_gather` epilogue (e.g. FastViT fc2: cuts 32 (sy) -> 4 (sy), 1781 -> ~480 insns!)
  hr_gather_done = False
  if not wide_out and any(vg for _, _, _, vg, _ in wr_meta) and all(
    vm is not None and len(vg) == 1 and len(rds) <= 2 for _, _, rds, vg, vm in wr_meta
  ):
    ep_start_len = len(asm.code)
    cached_hr: dict[str, int] = {}  # rname -> hr index in [2*(B+3), 2*(B+3)+1]
    loaded_g: tuple[str, ...] | None = None
    g_hrs = (2 * (B + 4), 2 * (B + 4) + 1, 2 * (B + 5), 2 * (B + 5) + 1)
    prev_wr_g: _ImgWrite | None = None
    ok_g = True
    for wr, _, needed_reads, v_gathers, vmatch in wr_meta:
      assert vmatch is not None
      vroot, (rr, hn) = vmatch
      g_names, g_lane = v_gathers[0]
      live_v = {B + 3} if cached_hr else set()
      if loaded_g is not None:
        live_v |= {B + 4, B + 5}
      _step_wr_coord(wr, prev_wr_g, live_v)
      prev_wr_g = wr

      # Evict stale cached shared reads (bias/scale) and load new ones via isam_f16 into B+3 (2 half4 slots)
      for rn in list(cached_hr):
        if rn not in needed_reads:
          del cached_hr[rn]
      to_load = [rn for rn in sorted(needed_reads) if rn not in cached_hr]
      if to_load:
        used_hrs = set(cached_hr.values())
        free_hrs = [h for h in (2 * (B + 3), 2 * (B + 3) + 1) if h not in used_hrs]
        rds_obj = [spec.ep_reads[rn] for rn in to_load]
        _emit_4_img_coords(rds_obj, {B + 3, B + 4, B + 5})
        cdsts = [R(B + 0, 0), R(B + 0, 2)]
        for ci, (rn, rd_o) in enumerate(zip(to_load, rds_obj, strict=True)):
          hslot = free_hrs[ci]
          asm.emit(isam_f16(R(hslot, 0), cdsts[ci], rd_o.tex_idx))
          cached_hr[rn] = hslot
        asm.emit(nop(0, sy=True))

      # Load 4-read transposed gather tuple ONCE per 4 rows into B+4, B+5 via 1 burst of 4 isam_f16 -> 1 (sy)!
      if g_names != loaded_g:
        g_objs = [spec.ep_reads[gn] for gn in g_names]
        _emit_4_img_coords(g_objs, {B + 3})
        cdsts = [R(B + 0, 0), R(B + 0, 2), R(B + 2, 0), R(B + 2, 2)]
        for gi, g_o in enumerate(g_objs):
          asm.emit(isam_f16(R(g_hrs[gi], 0), cdsts[gi], g_o.tex_idx))
        asm.emit(nop(0, sy=True))
        loaded_g = g_names

      src_hr = acc_lo_hr + hn * (acc_hi_hr - acc_lo_hr) + rr
      asm.emit(cov_f16f32(R(acc_f32_r, 0), R(src_hr, 0), rpt=3), nop(3))
      if not _emit_hr_gather_dag(asm, vroot, acc_f32_r, out_r, cached_hr, {(g_names, g_lane): g_hrs}):
        ok_g = False
        break
      asm.emit(nop(5, ss=True), stib_f32_4(R(acc_f32_r, 0), R(crd_r, 0), 0), nop(0, ss=True))
    if ok_g:
      hr_gather_done = True
    else:
      del asm.code[ep_start_len:]

  # Cache of currently loaded reusable ep_reads: rname -> vec4_reg_idx (in B+3..B+5)
  cached_rds: dict[str, int] = {}
  prev_wr: _ImgWrite | None = None

  # Wave constants leave registers after r11 that hold several writes' RGBA16F reads, all issued at once
  pre_hr: dict[str, int] = {}
  pre_wait = False

  def _preload(items: list[Any]) -> None:
    nonlocal pre_wait
    names: list[str] = []
    for _, _, rds, vg, _ in items:
      new = [rn for rn in sorted(rds) if rn not in names and spec.ep_reads[rn].tex_idx in half_tex]
      if vg or len(names) + len(new) > 2 * (fregs - B - 6):
        break
      names += new
    pre_hr.clear()
    used = set(cached_rds.values())
    temps = [R(0, 2), R(1, 3), R(crd_r, 2), R(crd_r, 3)] + [R(r, c) for r in (B, B + 2, B + 3, B + 4, B + 5) if r not in used for c in range(4)]
    for i, rn in enumerate(names):
      rd, dst = spec.ep_reads[rn], R(B + 6 + i // 2, 2 * (i % 2))
      for prev in reversed(names[:i]):
        dx, dy = (_const_diff(a, b, spec.dims) for a, b in ((rd.x_ast, spec.ep_reads[prev].x_ast), (rd.y_ast, spec.ep_reads[prev].y_ast)))
        if dx is not None and dy is not None:
          asm.add_imm(dst, R(pre_hr[prev], 0) // 2, dx, tmp=R(0, 2))
          asm.add_imm(dst + 1, R(pre_hr[prev], 0) // 2 + 1, dy, tmp=R(1, 3))
          break
      else:
        asm.eval_int(rd.x_ast, dst, ep_id_regs, temps)
        asm.eval_int(rd.y_ast, dst + 1, ep_id_regs, temps)
      asm.emit(nop(5))
      pre_hr[rn] = 2 * (B + 6) + i
    for rn in names:
      asm.emit(isam_f16(R(pre_hr[rn], 0), R(pre_hr[rn], 0) // 2, spec.ep_reads[rn].tex_idx))
    pre_wait = bool(names)

  def _put(wr: _ImgWrite) -> None:
    """Writes the result in `out_r`, or keeps it where its sum was."""
    if wide_out:
      rr, hn = _acc_group(spec, wr)
      asm.emit(nop(3, ss=True))
      for step in f16_of_f32(R(acc_lo_hr + hn * (acc_hi_hr - acc_lo_hr) + rr, 0), R(out_r, 0), R(crd_r, 0), R(acc_f32_r, 0)):
        asm.emit(*step, nop(5))
    else:
      asm.emit(nop(5, ss=True), stib_f32_4(R(out_r, 0), R(crd_r, 0), 0), nop(0, ss=True))

  if wide_out:
    asm.emit(mov_imm_f32(R(crd_r, 0), 2.0**24))
  wi = 0
  while not hr_gather_done and wi < len(wr_meta):
    # Fast path B: batch 4 consecutive simple `acc + unique_bias` writes (e.g. Q@K^T mask add: 4x fewer (sy) stalls!)
    if wave is None and not cached_rds and wi + 4 <= len(wr_meta):
      grp = wr_meta[wi : wi + 4]
      def _is_simple_add_rd(item: tuple[_ImgWrite, set[int], set[str], Any, Any]) -> str | None:
        _, _, rds, vg, vm = item
        if vg or len(rds) != 1 or vm is None:
          return None
        rn = next(iter(rds))
        if rd_use_count.get(rn, 0) != 1:
          return None
        vr = vm[0]
        if vr.op == "bin" and vr.args[0] == "add":
          lv, rv = vr.args[1], vr.args[2]
          if (lv.op == "acc" and rv.op == "rd") or (lv.op == "rd" and rv.op == "acc"):
            return rn
        return None
      rns = [_is_simple_add_rd(it) for it in grp]
      if all(rn is not None for rn in rns):
        b_hrs = (2 * (B + 4), 2 * (B + 4) + 1, 2 * (B + 5), 2 * (B + 5) + 1)
        g_objs = [spec.ep_reads[rn] for rn in rns]  # type: ignore[index]
        _emit_4_img_coords(g_objs, set())
        cdsts = [R(B + 0, 0), R(B + 0, 2), R(B + 2, 0), R(B + 2, 2)]
        for gi, g_o in enumerate(g_objs):
          asm.emit(isam_f16(R(b_hrs[gi], 0), cdsts[gi], g_o.tex_idx))
        asm.emit(nop(0, sy=True))
        for gi, (wr_g, _, _, _, vm_g) in enumerate(grp):
          assert vm_g is not None
          rr_g, hn_g = vm_g[1]
          _step_wr_coord(wr_g, prev_wr, {B + 4, B + 5})
          prev_wr = wr_g
          src_hr = acc_lo_hr + hn_g * (acc_hi_hr - acc_lo_hr) + rr_g
          asm.emit(
            cov_f16f32(R(acc_f32_r, 0), R(src_hr, 0), rpt=3),
            cov_f16f32(R(out_r, 0), R(b_hrs[gi], 0), rpt=3),
            nop(3),
            add_f32_vec4(R(acc_f32_r, 0), R(acc_f32_r, 0), R(out_r, 0), s1_vec=True),
            nop(5, ss=True),
            stib_f32_4(R(acc_f32_r, 0), R(crd_r, 0), 0),
            nop(0, ss=True),
          )
        wi += 4
        continue

    if wave is not None and any(rn not in pre_hr and spec.ep_reads[rn].tex_idx in half_tex for rn in wr_meta[wi][2]):
      _preload(wr_meta[wi:])
    wr, needed_bufs, needed_reads, v_gathers, vmatch = wr_meta[wi]
    wi += 1
    if not wide_out:
      _step_wr_coord(wr, prev_wr, set(cached_rds.values()))
    prev_wr = wr

    # Evict cached reads no longer needed by this write (or any future write)
    for rn in list(cached_rds):
      if rn not in needed_reads:
        del cached_rds[rn]

    # Allocate vec4 slots (B+3..B+5) for any needed_reads not yet cached
    rd_list = sorted(needed_reads)
    rd_vregs: dict[Any, int] = {}
    used_slots = set(cached_rds.values())
    issued_any = False
    for rname in rd_list:
      if rname in cached_rds:
        rd_vregs[rname] = cached_rds[rname]
        continue
      dst_v = next(s for s in (B + 3, B + 4, B + 5) if s not in used_slots)
      used_slots.add(dst_v)
      rd_vregs[rname] = dst_v
      if rname in pre_hr:
        asm.emit(cov_f16f32(R(dst_v, 0), R(pre_hr[rname], 0), rpt=3, sy=pre_wait))
        pre_wait = False
        continue
      rd = spec.ep_reads[rname]
      c_temps = [R(0, 2), R(1, 3)] + [
        R(r, c) for r in (B + 0, B + 2, B + 3, B + 4, B + 5) if r not in used_slots or r == dst_v for c in range(4)
      ]
      asm.eval_int(rd.x_ast, R(crd_r, 2), ep_id_regs, c_temps)
      asm.eval_int(rd.y_ast, R(crd_r, 3), ep_id_regs, c_temps)
      asm.emit(nop(5), isam_f32(R(dst_v, 0), R(crd_r, 2), rd.tex_idx), nop(0, ss=True))
      issued_any = True
      if rd_use_count.get(rname, 0) > 1:
        cached_rds[rname] = dst_v
    if issued_any:
      asm.emit(nop(0, sy=True))
    elif pre_hr:
      asm.emit(nop(2))

    # Materialize any transposed 4-read gathers `(r0.k, r1.k, r2.k, r3.k)` into 1 vec4 slot using free B+0, B+2!
    for gk in v_gathers:
      g_names, g_lane = gk
      dst_v = next(s for s in (B + 3, B + 4, B + 5) if s not in used_slots)
      used_slots.add(dst_v)
      rd_vregs[gk] = dst_v
      for pair_i in (0, 2):
        rd0 = spec.ep_reads[g_names[pair_i]]
        rd1 = spec.ep_reads[g_names[pair_i + 1]]
        t0 = [R(0, 2), R(1, 3)] + [R(r, c) for r in (B + 0, B + 2) for c in range(4)]
        asm.eval_int(rd0.x_ast, R(crd_r, 2), ep_id_regs, t0)
        asm.eval_int(rd0.y_ast, R(crd_r, 3), ep_id_regs, t0)
        asm.emit(nop(5), isam_f32(R(B + 0, 0), R(crd_r, 2), rd0.tex_idx), nop(0, ss=True))
        t1 = [R(0, 2), R(1, 3)] + [R(B + 2, c) for c in range(4)]
        asm.eval_int(rd1.x_ast, R(crd_r, 2), ep_id_regs, t1)
        asm.eval_int(rd1.y_ast, R(crd_r, 3), ep_id_regs, t1)
        asm.emit(
          nop(5),
          isam_f32(R(B + 2, 0), R(crd_r, 2), rd1.tex_idx),
          nop(0, sy=True, ss=True),
          mov_f32(R(dst_v, pair_i), R(B + 0, g_lane)),
          mov_f32(R(dst_v, pair_i + 1), R(B + 2, g_lane)),
        )
      asm.emit(nop(3))

    # Fast path: vectorized (rpt3) epilogue!
    vec_ok = False
    clobbered_crd = False
    if vmatch is not None:
      vroot, (rr, hn) = vmatch
      src_hr = acc_lo_hr + hn * (acc_hi_hr - acc_lo_hr) + rr
      asm.emit(cov_f16f32(R(acc_f32_r, 0), R(src_hr, 0), rpt=3), nop(3))
      # First try keeping reusable cached_rds preserved across writes!
      preserve = set(cached_rds.values())
      free_v = [r for r in (B + 0, B + 3, B + 4, B + 5) if r not in used_slots]
      if B + 0 not in free_v:
        free_v.insert(0, B + 0)
      vec_ok = _emit_vec4_dag(asm, vroot, out_r, acc_f32_r, rd_vregs, free_v, preserve)
      if not vec_ok and preserve:
        # Complex epilogue (e.g. erf-GELU) needs more vec4 regs: allow recycling cached_rds after use!
        vec_ok = _emit_vec4_dag(asm, vroot, out_r, acc_f32_r, rd_vregs, free_v, set())
        if vec_ok:
          cached_rds.clear()
      if not vec_ok:
        # Still tight (6 live vec4s): also lend `crd_r` (B+1) and recompute (ox, oy) right before stib!
        vec_ok = _emit_vec4_dag(asm, vroot, out_r, acc_f32_r, rd_vregs, free_v + [crd_r], set())
        if vec_ok:
          cached_rds.clear()
          clobbered_crd = True
      if vec_ok:
        if clobbered_crd and wide_out:
          asm.emit(mov_imm_f32(R(crd_r, 0), 2.0**24))
        elif clobbered_crd:
          # Recompute (ox, oy) into r(crd_r).xy without clobbering r(out_r)
          c_temps = [R(0, 2), R(1, 3), R(crd_r, 2), R(crd_r, 3)] + [
            R(r, c) for r in (B + 2, B + 3, B + 4, B + 5) for c in range(4)
          ]
          asm.eval_int(wr.x_ast, R(crd_r, 0), ep_id_regs, c_temps)
          asm.eval_int(wr.y_ast, R(crd_r, 1), ep_id_regs, c_temps)
        _put(wr)

    if not vec_ok:
      # Fallback: general scalar epilogue (evicts cache because scalar f_temps may reuse B+3..B+5)
      cached_rds.clear()
      hr_groups = {(spec.buf_map[bi][0], spec.buf_map[bi][1]) for bi in needed_bufs}
      acc_regs: dict[int, int] = {}
      if len(hr_groups) == 1:
        rr, hn = next(iter(hr_groups))
        src_hr = acc_lo_hr + hn * (acc_hi_hr - acc_lo_hr) + rr
        asm.emit(cov_f16f32(R(acc_f32_r, 0), R(src_hr, 0), rpt=3), nop(4))
        for bi in needed_bufs:
          acc_regs[bi] = R(acc_f32_r, spec.buf_map[bi][2])
      else:
        if len(needed_bufs) > 4:
          raise ValueError("Write references >4 distinct accumulators across multiple half4s")
        for si, bi in enumerate(sorted(needed_bufs)):
          rr, hn, ln = spec.buf_map[bi]
          src_hr = acc_lo_hr + hn * (acc_hi_hr - acc_lo_hr) + rr
          asm.emit(cov_f16f32(R(acc_f32_r, si), R(src_hr, ln), rpt=0))
          acc_regs[bi] = R(acc_f32_r, si)
        asm.emit(nop(4))

      rd_regs = {rn: R(vr, 0) for rn, vr in rd_vregs.items()}
      free_r = [r for r in (B + 3, B + 4, B + 5) if r not in rd_vregs.values()]
      f_temps = [R(r, c) for r in free_r for c in range(4)] + [R(crd_r, 2), R(crd_r, 3), R(0, 2), R(1, 3)]
      for li, lane_ast in enumerate(wr.lane_asts):
        counts: dict[str, int] = {}
        _count_fdef_uses(lane_ast, spec.ep_float_defs, counts)
        topo = [nm for nm in _fdef_topo_order(lane_ast, spec.ep_float_defs) if counts.get(nm, 0) > 1]
        cse: dict[str, int] = {}
        rem_temps = list(f_temps)
        for nm in topo:
          if len(rem_temps) <= 5:
            break
          t_reg = rem_temps.pop(0)
          asm.eval_f32(spec.ep_float_defs[nm], t_reg, acc_regs, rd_regs, spec.ep_float_defs, rem_temps, cse)
          asm.emit(nop(3))
          cse[nm] = t_reg
        asm.eval_f32(lane_ast, R(out_r, li), acc_regs, rd_regs, spec.ep_float_defs, rem_temps, cse)
      _put(wr)

  if wide_out:
    # a wave's rows are all in lines of their own, and the L2 cache takes 16 bytes of a line as fast as 8
    first_wr = min(spec.writes, key=lambda w: _eval_int_ast(w.x_ast, dict.fromkeys(spec.dims, 0)))
    at = [R(B + i // 2, 2 * (i % 2)) for i in range(4)]
    temps = [R(0, 2), R(1, 3)] + [R(r, c) for r in (B + 2, B + 3, B + 4, B + 5) for c in range(4)]
    asm.eval_int(first_wr.x_ast, at[0], ep_id_regs, temps)
    asm.eval_int(first_wr.y_ast, at[0] + 1, ep_id_regs, temps)
    asm.emit(nop(5), shr_b_imm(at[0], at[0], 1), nop(5))
    for i in range(1, 4):
      asm.emit(add_s_imm(at[i], at[0], i), add_s_imm(at[i] + 1, at[0] + 1, 0))
    asm.emit(nop(5))
    asm.emit(*(stib_u32_4(R(acc_lo_hr // 2 + i, 0), at[i]) for i in range(4)))

  return _finish(asm, br_skip_ep_idx), fregs, hregs, shmem_bytes


def _finish(asm: _A6xxAsm, br_skip_ep_idx: int | None = None) -> list[int]:
  # everything after the last branch or barrier, once what the loop left running is done
  first = 1 + max(i for i, x in enumerate(asm.code) if x >> 61 == 7 or (x >> 61 == 0 and x >> 52 & 0xFF))
  asm.code.insert(first, nop(5))
  asm.pack(first + 1)
  asm.emit(nop(0, sy=True, ss=True))
  if br_skip_ep_idx is not None:
    asm.code[br_skip_ep_idx] = br_not_p0(len(asm.code) - br_skip_ep_idx)
    asm.emit(nop_jp())
  asm.emit(end_op())
  return asm.code


# ---------------------------------------------------------------------------
# Binary patching entry point
# ---------------------------------------------------------------------------

def _read_u32(lib: bytes | bytearray, off: int) -> int:
  return struct.unpack_from("<I", lib, off)[0]


def try_compile_a6xx_gemm(src: str, lib: bytes) -> bytes | None:
  """Attempt to replace `lib`'s shader code with our THREAD128+MERGEDREGS A6xx GEMM binary.

  Returns patched `bytes` (tagged with `A6XX_T128_MERG_MAGIC`), or `None` to keep `libCB` output.
  """
  spec = _parse_kernel(src)
  if spec is None:
    return None
  try:
    insns, fregs, hregs, shmem_bytes = _assemble_gemm(spec)
  except Exception:
    return None

  ofs = _read_u32(lib, 0xC0)
  sz = _read_u32(lib, 0x100)
  rdo = _read_u32(lib, 0x34)
  ido = _read_u32(lib, 0x110)

  code_bytes = struct.pack(f"<{len(insns)}Q", *insns)
  b = bytearray(lib)
  if len(code_bytes) <= sz:
    pad_n = (sz - len(code_bytes)) // 8
    b[ofs : ofs + sz] = code_bytes + struct.pack(f"<{pad_n}Q", *([end_op()] * pad_n))
  else:
    # Splice in-place at `ofs` (keeping 0xC0 image_offset identical so cdoff constant scan stays valid!)
    # and shift `ido` (0x110, which sits right after ofs+sz) by `new_sz - sz`.
    new_sz = (len(code_bytes) + 127) & ~127
    pad_n = (new_sz - len(code_bytes)) // 8
    padded = code_bytes + struct.pack(f"<{pad_n}Q", *([end_op()] * pad_n))
    b[ofs : ofs + sz] = padded
    delta = new_sz - sz
    struct.pack_into("<I", b, 0x100, new_sz)
    ido += delta
    struct.pack_into("<I", b, 0x110, ido)

  # Update register footprints, shmem size, reset prg_offset=0, ensure branchstack >= 4 (word is 2*brnchstck)
  struct.pack_into("<I", b, rdo + 0x14, fregs)
  struct.pack_into("<I", b, rdo + 0x18, hregs)
  struct.pack_into("<I", b, ido + 0xC4, 0)
  if shmem_bytes > 0:
    struct.pack_into("<I", b, ido + 0xD8, shmem_bytes)
  min_bs = 8 if spec.splitk_lidx is not None else 4
  if _read_u32(b, ido + 0x108) < min_bs:
    struct.pack_into("<I", b, ido + 0x108, min_bs)

  # Append magic trailer so QCOMProgramData._parse_lib activates THREAD128 + MERGEDREGS
  # (never overlaps code section because QCOMProgramData slices lib[ofs : ofs + sz]!)
  b.extend(A6XX_T128_MERG_MAGIC)
  return bytes(b)


def _can_widen_b(spec: _GemmSpec, width: int) -> bool:
  """Whether B's texels always come in aligned pairs, so that two RGBA16F texels can be read as one RGBA32_UINT."""
  # the 1x4 loop that takes two steps of k at a time
  two_k = (spec.u_m, spec.u_n, len(spec.loops)) == (1, 4, 1) and spec.k_iters % 2 == 0
  if not (spec.u_n == 8 or two_k) or width % 2 or any(b_dx % 2 for _, _, _, b_dx in spec.loops):
    return False
  if any(spec.b_kk_dx[i] % 2 or spec.b_kk_dx[i + 1] != spec.b_kk_dx[i] + 1 for i in (0, 2)):
    return False
  # the base is affine in the ids: even at 0 and after one step of each id is even everywhere
  zero = dict.fromkeys(spec.dims, 0)
  ids = [zero, *({**zero, d: 1} for d, n in spec.dims.items() if n > 1)]
  return all(_eval_int_ast(x, env) % 2 == 0 for x in spec.b_base_x for env in ids)


def _acc_group(spec: _GemmSpec, wr: _ImgWrite) -> tuple[int, int] | None:
  """The row and column group of the sums that `wr` is made from, if it's only one."""
  bufs: set[int] = set()
  for lane in wr.lane_asts:
    _collect_refs(lane, spec.ep_float_defs, bufs, set())
  groups = {spec.buf_map[b][:2] for b in bufs}
  return groups.pop() if len(groups) == 1 else None


def _can_widen_out(spec: _GemmSpec, width: int) -> bool:
  """Whether a thread's eight RGBA16F texels are next to each other from an even one on, each made from its own sums.

  If so, puts the sums in the same order.
  """
  zero = dict.fromkeys(spec.dims, 0)
  ws = sorted(spec.writes, key=lambda w: _eval_int_ast(w.x_ast, zero))
  ax = _affine(ws[0].x_ast, spec.dims)
  if width % 2 or len(ws) != 8 or ax is None or ax[0] % 2 or any(c % 2 for c in ax[1].values()):
    return False
  if any((_const_diff(w.x_ast, ws[0].x_ast, spec.dims), _const_diff(w.y_ast, ws[0].y_ast, spec.dims)) != (i, 0) for i, w in enumerate(ws)):
    return False
  order = [_acc_group(spec, w) for w in ws]
  if set(order) != {(0, h) for h in range(8)}:
    return False
  hs = [h for _, h in order]
  spec.b_base_x, spec.b_base_y = ([b[h] for h in hs] for b in (spec.b_base_x, spec.b_base_y))
  spec.buf_map = {b: (r, hs.index(h), lane) for b, (r, h, lane) in spec.buf_map.items()}
  return True


def _interleaved_order(dims: dict[str, int]) -> str:
  """The order for `_reorder_ids` that deals the ids' bits out in turn, so neighbouring threads share rows of A and columns of B.

  By default only lidx0 changes between neighbours. Then each read takes from as many cache lines as it can.
  """
  sizes = {n: dims.get(f"lidx{n}", 1) for n in "210"}
  if any(s & (s - 1) for s in sizes.values()):
    return ""
  left = {n: s.bit_length() - 1 for n, s in sizes.items()}
  return "".join(n for bit in range(max(left.values())) for n in "210" if bit < left[n])


def compile_ir3_gemm(src: str, fp16_params: frozenset[int] = frozenset()) -> bytes | None:
  """The same A6xx GEMM binary in the container of tinygrad's IR3 compiler, so no Qualcomm compiler is involved.

  `src` is the kernel as tinygrad's OpenCL renderer writes it, only read for its structure.
  `fp16_params` has the slots of the arguments stored as RGBA16F.
  Returns the library, or `None` for a kernel that is left to IR3. It ends with a mask of the textures to bind as RGBA32_UINT
  at half their width, `WIDE_OUT` if the written image is too, in its high half one more than the slot of the argument that is read as
  UBO 0, and `A6XX_T128_MERG_MAGIC`.
  """
  spec = _parse_kernel(src)
  if spec is None:
    return None
  textures = re.findall(r"read_only image2d_t data(\d+)_\d+_(\d+)_4", src)
  slot_b, width_b = map(int, textures[spec.tex_b])
  slot_a, width_a = map(int, textures[spec.tex_a])
  # the only image that is written
  slot_out, width_out = map(int, re.findall(r"write_only image2d_t data(\d+)_\d+_(\d+)_4", src)[0])
  wide_out = (spec.u_m, spec.u_n) == (1, 32) and slot_out in fp16_params and _can_widen_out(spec, width_out)
  wave: _WaveConst | _RowConst | None = None
  if {slot_a, slot_b} <= fp16_params:
    wave = _plan_row_const(spec, width_a, width_b) if spec.u_m >= 12 else _plan_wave_const(spec, width_a, width_b)
  half_tex = frozenset(i for i, (slot, _) in enumerate(textures) if int(slot) in fp16_params)
  if ((spec.u_m, spec.u_n) == (1, 32) or spec.u_m >= 12) and wave is None:
    return None
  wide_b = spec.tex_a != spec.tex_b and slot_b in fp16_params and _can_widen_b(spec, width_b)
  try:
    if wave is not None:
      insns, fregs, hregs, shmem_bytes = [], 0, 0, 0
      if isinstance(wave, _RowConst) and (at_once := _plan_row_const(spec, width_a, width_b, all_at_once=True)) is not None:
        with contextlib.suppress(ValueError):  # the results may need more registers
          insns, fregs, hregs, shmem_bytes = _assemble_gemm(spec, cl_abi=False, wave=at_once, half_tex=half_tex)
      if not insns:
        insns, fregs, hregs, shmem_bytes = _assemble_gemm(spec, cl_abi=False, wave=wave, half_tex=half_tex, wide_out=wide_out)
    else:
      insns, fregs, hregs, shmem_bytes = _assemble_gemm(spec, cl_abi=False, wide_b=wide_b, order=_interleaved_order(spec.dims))
  except Exception:
    return None
  from tinygrad.runtime.autogen import mesa

  code = struct.pack(f"<{len(insns)}Q", *insns)
  size = (len(code) + 127) & ~127
  code += struct.pack("<Q", end_op()) * ((size - len(code)) // 8)
  n_tex = len(textures)

  v = mesa.struct_ir3_shader_variant()
  v.info.size = size
  v.info.max_reg, v.info.max_half_reg = fregs - 1, hregs - 1
  v.info.double_threadsize = v.mergedregs = True
  v.branchstack = 4 if spec.splitk_lidx is not None else 2
  v.shared_size = shmem_bytes
  v.cs.work_group_id, v.cs.local_invocation_id = 0xCF, 0  # r51.w, r0.x
  v.image_mapping.num_tex = n_tex
  for i in range(n_tex):
    v.image_mapping.tex_to_image[i] = i
  v.num_uavs = n_tex + 1  # textures, and the image it writes
  flags = wide_b << spec.tex_b
  if isinstance(wave, _RowConst):
    flags = 1 << spec.tex_b | (slot_a + 1) << 16
  elif wave is not None:
    flags = wave.wide_a << spec.tex_a | wide_out * WIDE_OUT | (slot_b + 1) << 16
  return bytes(v) + bytes(mesa.struct_ir3_const_state()) + code + struct.pack("<I", flags) + A6XX_T128_MERG_MAGIC
