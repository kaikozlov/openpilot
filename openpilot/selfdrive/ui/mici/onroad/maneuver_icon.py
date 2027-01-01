"""Maneuver icons, drawn as strokes: the way to go, and faint, the road it leaves or joins."""
import math
from functools import cache

import numpy as np
import raylib_nb as rl

from openpilot.selfdrive.navigation.model_map import ODIN_GROUPS
from openpilot.selfdrive.navigation.odin import mapbox_to_odin
from openpilot.selfdrive.navigation.renderer import draw_segments
from openpilot.system.ui.lib.application import gui_app

Maneuver = tuple[str, int]  # one of model_map's groups or 'straight', side: -1 left, 1 right
Line = list[tuple[float, float]]

GRID = 40  # the icons are laid out on a square of this size
STROKE = 5.5
HEAD = 9
FAINT = 0.35
STRAIGHT: Maneuver = ('straight', 0)


def get_maneuver(kind: str, modifier: str) -> Maneuver:
  """For Mapbox's maneuver type and modifier."""
  if kind.startswith('exit r'):  # out of a roundabout
    kind = 'roundabout'
  group, side = ODIN_GROUPS.get(mapbox_to_odin(kind, modifier), STRAIGHT)
  if group == 'turn' and 'sharp' in modifier:
    group = 'sharp'
  if group == 'roundabout':
    side = -1 if 'left' in modifier else 1 if 'right' in modifier else 0
  if group in ('ramp', 'merge') and side == 0:
    return STRAIGHT
  return group, side


def _curve(a, b, c, n: int = 8) -> Line:
  """A rounded corner from a to c."""
  return [tuple((1 - t) ** 2 * np.array(a) + 2 * t * (1 - t) * np.array(b) + t ** 2 * np.array(c)) for t in np.linspace(0, 1, n)]


def _arc(center: tuple[float, float], radius: float, start: float, end: float) -> Line:
  """Degrees clockwise from the top."""
  return [(center[0] + radius * math.sin(a), center[1] - radius * math.cos(a)) for a in np.radians(np.linspace(start, end, 24))]


def _lines(group: str, side: int) -> tuple[Line, Line]:
  """(the way to go, the faint road). The left side is drawn mirrored."""
  if group == 'turn':
    return [(11, 36), (11, 23), *_curve((11, 23), (11, 15), (19, 15)), (33, 15)], []
  if group == 'sharp':
    return [(11, 36), (11, 14), *_curve((11, 14), (11, 7), (17, 12)), (32, 27)], []
  if group == 'slight':
    return [(14, 36), (14, 24), *_curve((14, 24), (14, 20), (17, 17)), (28, 6)], []
  if group in ('keep', 'exit', 'ramp'):
    return [(13, 36), (13, 28), *_curve((13, 28), (13, 23), (17, 19)), (29, 7)], [(13, 28), (13, 5)]
  if group == 'merge':
    return [(9, 36), (9, 32), *_curve((9, 32), (9, 27), (13, 23)), (19, 17), *_curve((19, 17), (23, 13), (23, 8)), (23, 5)], [(23, 36), (23, 20)]
  if group == 'uturn':
    return [(11, 36), (11, 15), *_arc((20, 15), 9, -90, 90), (29, 26)], []
  if group == 'roundabout':
    # counterclockwise: past the top for an exit to the left, which is drawn mirrored
    center, radius = ((12, 20) if side else (20, 24)), 7.5
    exit_at, end = {1: (90, (35, 20)), 0: (0, (20, 4)), -1: (450, (35, 20))}[side]
    return [(center[0], 38), *_arc(center, radius, 180, exit_at), end], _arc(center, radius, 180, 540)
  return [(20, 36), (20, 5)], []


def _strokes(way: Line) -> list[Line]:
  """An arrow: the line and its head."""
  (x, y), (px, py) = way[-1], way[-2]
  angle = math.atan2(y - py, x - px)
  return [way, *([(x, y), (x - HEAD * math.cos(angle + turn * math.pi / 4), y - HEAD * math.sin(angle + turn * math.pi / 4))] for turn in (-1, 1))]


@cache
def _alpha(group: str, side: int, size: int) -> np.ndarray:
  image, faint = (np.zeros((size, size), dtype=np.uint8) for _ in range(2))
  scale = size / GRID

  def stroke(target: np.ndarray, points: Line, width: float = STROKE):
    points_px = np.array([(GRID - x if side < 0 else x, y) for x, y in points]) * scale
    draw_segments(target, points_px[:-1], points_px[1:], width * scale / 2, 255)

  if group == 'arrive':  # a pin
    t = np.linspace(0, 1, 24)
    points = np.column_stack((np.full(24, 20.0), 14 + 23 * t)) * scale
    draw_segments(image, points, points, (10.5 * (1 - t) ** 0.8 + 0.8) * scale, 255)
    draw_segments(image, points[:1], points[:1], 4 * scale, 0, overlay=True)
    return image

  way, road = _lines(group, side)
  for line in _strokes(way):
    stroke(image, line)
  if road:
    stroke(faint, road)
  return np.maximum(image, (faint * FAINT).astype(np.uint8))


# the directions of a lane share the line they start on, to draw them over each other
LANE_LINES: dict[str, Line] = {
  'straight': [(20, 37), (20, 5)],
  'right': [(20, 37), (20, 24), *_curve((20, 24), (20, 16), (27, 16)), (35, 16)],
  'slightRight': [(20, 37), (20, 26), *_curve((20, 26), (20, 21), (23, 18)), (33, 7)],
}


@cache
def _lane_alpha(directions: tuple[str, ...], size: int) -> np.ndarray:
  image = np.zeros((size, size), dtype=np.uint8)
  scale = size / GRID
  for direction in directions:
    left = direction.lower().endswith('left')
    way = LANE_LINES.get(direction.replace('Left', 'Right').replace('left', 'right'), LANE_LINES['straight'])
    for line in _strokes(way):
      points = np.array([(GRID - x if left else x, y) for x, y in line]) * scale
      draw_segments(image, points[:-1], points[1:], STROKE * scale / 2, 255)
  return image


@cache
def lane_texture(directions: tuple[str, ...], size: int) -> rl.Texture:
  """The arrows of a lane, for cereal's directions."""
  return alpha_texture(_lane_alpha(directions, round(size * gui_app._scale)), size)


def lane_extent(directions: tuple[str, ...]) -> tuple[float, float]:
  """From where to where its arrows go, of the width of the icon."""
  left = any(d.lower().endswith('left') for d in directions)
  right = any(d.lower().endswith('right') for d in directions)
  return (2 if left else 11) / GRID, (38 if right else 29) / GRID


@cache
def maneuver_texture(maneuver: Maneuver, size: int) -> rl.Texture:
  return alpha_texture(_alpha(*maneuver, round(size * gui_app._scale)), size)


def alpha_texture(alpha: np.ndarray, size: int) -> rl.Texture:
  """White, to tint."""
  pixels = len(alpha)
  rgba = np.full((pixels, pixels, 4), 255, dtype=np.uint8)
  rgba[..., 3] = alpha
  texture = rl.load_texture_from_image(rl.Image(None, pixels, pixels, 1, rl.PixelFormat.PIXELFORMAT_UNCOMPRESSED_R8G8B8A8))
  rl.update_texture(texture, rgba)
  rl.set_texture_filter(texture, rl.TextureFilter.TEXTURE_FILTER_BILINEAR)
  texture.width, texture.height = size, size
  return texture
