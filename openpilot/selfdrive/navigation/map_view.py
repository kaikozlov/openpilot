"""The map frames mapsd publishes for the model, recolored for people."""
from dataclasses import dataclass, field
from functools import lru_cache

import numpy as np

from openpilot.selfdrive.navigation import model_map
from openpilot.selfdrive.navigation.renderer import EGO, ROUTE_INTENSITY, SIZE

assert (SIZE, SIZE / 2, SIZE * model_map.CAR_AT) == (model_map.SIZE, *EGO)  # the car is at the same place in both kinds of frames

SIDE_STREETS = 0.25  # how much of them is left without detail
ROUTE_ROAD_LEVEL = 175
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
  line: np.ndarray  # the route ahead, in pixels of the image
  marks: np.ndarray  # from where to where it goes through a maneuver, in pixels along it
  changes: list[tuple[float, str, int]] = field(default_factory=list)  # the next road changes: meters, group, side


def map_view(data, detail: float = 1.0) -> MapView:
  """From a frame of either kind of model. detail: from 0, only the bigger roads, to 1."""
  changes = []
  if len(data) < model_map.FRAME_SIZE + model_map.LINE_SIZE:
    roads = np.frombuffer(data, dtype=np.uint8, count=SIZE * SIZE).reshape(SIZE, SIZE)
    roads = np.where(roads == ROUTE_INTENSITY, ROUTE_ROAD_LEVEL, roads)  # the line of the route covers it
    meters_per_pixel = 1.0
  else:
    (roads, _, _), numbers = model_map.unpack(data)
    meters_per_pixel = model_map.METERS_PER_PIXEL
    for change in numbers[:2 * model_map.CHANGE_LEN].reshape(2, -1):
      groups, (side, _, exists, distance, *_) = change[:len(model_map.GROUPS)], change[len(model_map.GROUPS):]
      if exists:
        changes.append((float(distance) * 1000, model_map.GROUPS[int(groups.argmax())], int(side)))

  image = np.take(road_colors(round(detail, 1)).view(np.uint32)[:, 0], roads).view(np.uint8).reshape(SIZE, SIZE, 4)
  return MapView(image, meters_per_pixel, *model_map.unpack_line(data), changes)
