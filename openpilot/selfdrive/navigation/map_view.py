"""The map frames mapsd publishes for the model, recolored for people."""
from dataclasses import dataclass, field
from functools import lru_cache

import numpy as np

from openpilot.selfdrive.navigation import model_map
from openpilot.selfdrive.navigation.renderer import EGO, ROUTE_INTENSITY, SIZE

assert (SIZE, SIZE / 2, SIZE * model_map.CAR_AT) == (model_map.SIZE, *EGO)  # the car is at the same place in both kinds of frames

ROUTE_COLOR = (66, 226, 124)
MANEUVER_COLOR = (214, 255, 226)  # of the route through the next maneuver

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


def map_view(data, detail: float = 1.0) -> MapView:
  """From a frame of either kind of model. detail: from 0, only the route and the bigger roads, to 1."""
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
  _paint(image, _widen(route, 2), (0, 0, 0))  # apart from the roads along it
  route = _widen(route, 1)
  _paint(image, route, ROUTE_COLOR)
  if maneuver is not None:
    _paint(image, np.minimum(_widen(maneuver, 1), route), MANEUVER_COLOR)
  return MapView(image, meters_per_pixel, changes)
