"""The map frames mapsd publishes for the model, recolored for people."""
import math
from dataclasses import dataclass, field
from functools import lru_cache

import numpy as np

from openpilot.selfdrive.navigation import model_map
from openpilot.selfdrive.navigation.renderer import EGO, ROUTE_INTENSITY, SIZE

assert (SIZE, SIZE / 2, SIZE * model_map.CAR_AT) == (model_map.SIZE, *EGO)  # the car is at the same place in both kinds of frames

ROUTE_COLOR = (64, 148, 255)
UNUSED_ROUTE_COLOR = (176, 180, 188)  # the model doesn't get this one. it's dashed too
MANEUVER_COLOR = (255, 255, 255)  # of the route through the next maneuver, which ends in an arrowhead

DASH, DASH_PERIOD = 5.5, 9.0  # pixels
ARROW_SIZE = 7.5  # pixels, from the middle of the head to its tip is 0.72 of it
ARROW_EDGE = 1.6  # black around it
MIN_MARK = 8  # pixels, a shorter piece of a maneuver has no clear direction

SIDE_STREETS = 0.25  # how much of them is left without detail
SIDE_STREET_LEVEL = max(model_map.ROAD_LEVELS['unclassified'], model_map.ROAD_LEVELS['residential'])


@lru_cache(maxsize=32)
def road_colors(detail: float) -> np.ndarray:
  """RGBA for each brightness in a frame. Highways stand out, side streets fade without detail. A bit of blue keeps the roads apart from the text."""
  levels = np.arange(256)
  light = np.interp(levels, [0, 115, 155, 255], [0, 52, 84, 150])
  light *= np.interp(levels, [SIDE_STREET_LEVEL, SIDE_STREET_LEVEL + 10], [SIDE_STREETS + (1 - SIDE_STREETS) * detail, 1])
  colors = np.full((256, 4), 255, dtype=np.uint8)
  colors[:, :3] = np.round(light[:, None] * np.array([0.92, 0.98, 1.08]))
  return colors


@dataclass
class MapView:
  image: np.ndarray  # RGBA
  meters_per_pixel: float
  changes: list[tuple[float, str, int]] = field(default_factory=list)  # the next road changes: meters, group, side


def _widen(line: np.ndarray, pixels: int) -> np.ndarray:
  for _ in range(pixels):
    wide = line.copy()
    np.maximum(wide[1:], line[:-1], out=wide[1:])
    np.maximum(wide[:-1], line[1:], out=wide[:-1])
    np.maximum(wide[:, 1:], line[:, :-1], out=wide[:, 1:])
    np.maximum(wide[:, :-1], line[:, 1:], out=wide[:, :-1])
    line = wide
  return line


def _paint(image: np.ndarray, mask: np.ndarray, color: tuple[int, int, int]):
  rows, cols = np.nonzero(mask)
  alpha = mask[rows, cols, None].astype(np.uint16)
  image[rows, cols, :3] = (image[rows, cols, :3] * (255 - alpha) + np.array(color, dtype=np.uint16) * alpha) // 255


def _around(mask: np.ndarray, room: int) -> tuple[slice, slice]:
  """The part of the picture with the mask in it, so the rest isn't worked on."""
  rows, cols = (np.flatnonzero(mask.any(axis=axis)) for axis in (1, 0))
  if not len(rows):
    return slice(0, 0), slice(0, 0)
  return slice(max(int(rows[0]) - room, 0), int(rows[-1]) + room + 1), slice(max(int(cols[0]) - room, 0), int(cols[-1]) + room + 1)


def _dashed(route: np.ndarray, car: tuple[float, float], driven: float) -> np.ndarray:
  """Rings around the car cut it into dashes, which stay where they are on the road. driven: in pixels"""
  rows, cols = np.nonzero(route)
  dashes = np.zeros_like(route)
  on = (np.hypot(cols - car[0], rows - car[1]) + driven) % DASH_PERIOD < DASH
  dashes[rows[on], cols[on]] = route[rows[on], cols[on]]
  return dashes


def _mark_end(mark: np.ndarray, car: tuple[float, float]) -> tuple[np.ndarray, np.ndarray] | None:
  """Where the marked part of the route ends, and its direction there, as x and y. It starts at the end that is nearer to the car."""
  cells = {(int(x), int(y)) for y, x in np.argwhere(mark[::2, ::2] > 100)}  # every other pixel is enough to follow it
  if not cells:
    return None
  edge = [min(cells, key=lambda cell: math.hypot(2 * cell[0] - car[0], 2 * cell[1] - car[1]))]
  cells.remove(edge[0])
  steps = [edge]
  while edge:
    near = {(x + dx, y + dy) for x, y in edge for dx in (-1, 0, 1) for dy in (-1, 0, 1)} & cells
    cells -= near
    edge = list(near)
    if edge:
      steps.append(edge)
  back = max(len(steps) - 6, 0)
  tip, before = 2 * np.mean(steps[-1], axis=0), 2 * np.mean(steps[back], axis=0)
  length = math.hypot(*(tip - before))
  return (tip, (tip - before) / length) if length >= MIN_MARK else None


def _arrowhead(mask: np.ndarray, tip: np.ndarray, way: np.ndarray, grow: float):
  """Adds it to the mask."""
  reach = math.ceil(ARROW_SIZE + grow) + 1
  left, top = (max(int(v) - reach, 0) for v in tip)
  area = mask[top:int(tip[1]) + reach + 1, left:int(tip[0]) + reach + 1]
  y, x = np.mgrid[:area.shape[0], :area.shape[1]]
  x, y = x + left - tip[0], y + top - tip[1]
  ahead, side = x * way[0] + y * way[1], abs(x * way[1] - y * way[0])
  outside = np.maximum(-0.45 * ARROW_SIZE - ahead, (side + 0.72 * ahead - 0.72 * ARROW_SIZE) / math.hypot(1, 0.72)) - grow
  np.maximum(area, np.round(255 * np.clip(0.5 - outside, 0, 1)).astype(np.uint8), out=area)


def _paint_route(image: np.ndarray, route: np.ndarray, used: bool, driven: float):
  rows, cols = area = _around(route, 2)
  route = _widen(route[area], 1)
  _paint(image[area], _widen(route, 1), (0, 0, 0))  # apart from the roads along it
  if used:
    _paint(image[area], route, ROUTE_COLOR)
  else:
    _paint(image[area], _dashed(route, (EGO[0] - cols.start, EGO[1] - rows.start), driven), UNUSED_ROUTE_COLOR)


def _paint_maneuver(image: np.ndarray, mark: np.ndarray, arrow: bool):
  rows, cols = area = _around(mark, math.ceil(ARROW_SIZE) + 3)
  mark = mark[area]
  end = _mark_end(mark, (EGO[0] - cols.start, EGO[1] - rows.start)) if arrow else None
  for pixels, grow, color in ((3, ARROW_EDGE, (0, 0, 0)), (1, 0.0, MANEUVER_COLOR)):
    line = _widen(mark, pixels)
    if end is not None:
      _arrowhead(line, *end, grow)
    _paint(image[area], line, color)


def map_view(data, detail: float = 1.0, used: bool = True, driven: float = 0.0) -> MapView:
  """From a frame of either kind of model. detail: from 0, only the route and the bigger roads, to 1.
  used: whether the model gets the route. driven: in pixels"""
  changes = []
  if len(data) < model_map.FRAME_SIZE:
    roads = np.frombuffer(data, dtype=np.uint8, count=SIZE * SIZE).reshape(SIZE, SIZE)
    # Only the route's exact level (and its neighbors), so antialiased road edges passing through that grey stay roads.
    route = np.where(abs(roads.astype(np.int16) - ROUTE_INTENSITY) <= 1, 255, 0).astype(np.uint8)
    maneuver, meters_per_pixel = None, 1.0
  else:
    (roads, route, maneuver), numbers = model_map.unpack(data)
    meters_per_pixel = model_map.METERS_PER_PIXEL
    for change in numbers[:2 * model_map.CHANGE_LEN].reshape(2, -1):
      groups, (side, _, exists, distance, *_) = change[:len(model_map.GROUPS)], change[len(model_map.GROUPS):]
      if exists:
        changes.append((float(distance) * 1000, model_map.GROUPS[int(groups.argmax())], int(side)))

  image = np.take(road_colors(round(detail, 1)).view(np.uint32)[:, 0], roads).view(np.uint8).reshape(SIZE, SIZE, 4)
  _paint_route(image, route, used, driven)
  if maneuver is not None:
    _paint_maneuver(image, maneuver, arrow=not changes or changes[0][1] != 'uturn')  # the two sides of that one touch
  return MapView(image, meters_per_pixel, changes)
