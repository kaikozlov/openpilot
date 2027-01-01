#!/usr/bin/env python3
"""A map with a longer view ahead, for the screen on fast roads. The model's own map from mapsd ends 400 m ahead, a few seconds at highway speed.

It only reads the tiles mapsd has cached along the route, so it makes no requests of its own."""
import math
import time
from functools import lru_cache

import numpy as np

import openpilot.cereal.messaging as messaging
from msgq.visionipc import VisionIpcServer
from openpilot.cereal.visionipc import VisionStreamType
from openpilot.common.realtime import Ratekeeper
from openpilot.common.swaglog import cloudlog
from openpilot.selfdrive.navigation import model_map
from openpilot.selfdrive.navigation.helpers import DrivenDistance, latest_gps_source
from openpilot.selfdrive.navigation.pmtiles import PMTiles
from openpilot.selfdrive.navigation.renderer import EARTH_CIRCUMFERENCE, MapRenderer, mercator
from openpilot.selfdrive.navigation.route import RouteTracker, global_position, local_meters
from openpilot.selfdrive.navigation.tiles import RemoteTiles

UPDATE_FREQ = 10  # Hz
DRAW_PERIOD = 5  # updates, 2 Hz. the screen moves the map on in between
MIN_SPEED = 15.0  # m/s
RETRY_SECONDS = 10
RELOCATE_SECONDS = 10  # off the route

AHEAD = 1500.0  # meters from the car to the top of the picture
METERS_PER_PIXEL = AHEAD / (model_map.SIZE * model_map.CAR_AT)
FRAME_SIZE = model_map.FRAME_SIZE + model_map.LINE_SIZE
VIEW_AHEAD, VIEW_RADIUS = 600.0, 1250.0  # meters, a circle around what the screen shows
MIN_ROAD_LEVEL = model_map.RAMP_LEVEL  # and brighter: no side streets


class CachedTiles(RemoteTiles):
  """The tiles on disk. One that is not there is an OSError."""
  def _fetch(self, offset: int, length: int) -> bytes:
    raise OSError('Tile not cached')

  @property
  def current(self) -> bool:
    try:
      return self.version.read_text() == f'{self.etag} {self.size}'
    except OSError:
      return False


class WideMap:
  def __init__(self):
    self.route = np.empty((0, 2))
    self.tracker: RouteTracker | None = None
    self.changes: list[model_map.RoadChange] = []
    self.driven = DrivenDistance()
    self.off_route_since: float | None = None
    self.tiles: CachedTiles | None = None
    self.renderer: MapRenderer | None = None
    self.big_roads = lru_cache(maxsize=64)(self._load_big_roads)
    self.retry_at = 0.0
    self.updates = 0

  def start_route(self):
    """Progress along the route starts over: the car can be anywhere on it."""
    self.tracker = RouteTracker(self.route) if len(self.route) >= 2 else None
    self.off_route_since = None

  def _load_big_roads(self, x: int, y: int) -> model_map.Roads | None:
    assert self.renderer is not None
    tile = self.renderer.model_roads(x, y)
    if tile is None:
      return None
    points, starts, levels = tile
    keep = levels >= MIN_ROAD_LEVEL
    counts = np.diff(starts)
    return points[np.repeat(keep, counts)], np.r_[0, np.cumsum(counts[keep])], levels[keep]

  def roads_around(self, longitude: float, latitude: float, center) -> model_map.Roads:
    """In east/north meters from the position, those around the center that are there."""
    assert self.renderer is not None
    points, starts, levels = [np.empty((0, 2))], [np.zeros(1, dtype=int)], [np.empty(0, dtype=np.uint8)]
    count = 0
    for x, y in self.renderer.view_tiles(*center, VIEW_RADIUS):
      try:
        tile = self.big_roads(x, y)
      except OSError:
        continue
      if tile is not None and len(tile[2]):
        points.append(tile[0])
        starts.append(tile[1][1:] + count)
        levels.append(tile[2])
        count += len(tile[0])
    delta = np.concatenate(points) - mercator(np.array([[longitude, latitude]]))[0]
    delta[:, 0] = (delta[:, 0] + 0.5) % 1.0 - 0.5  # wrap across the antimeridian
    delta *= np.array([1, -1]) * EARTH_CIRCUMFERENCE * math.cos(math.radians(latitude))
    return delta, np.concatenate(starts), np.concatenate(levels)

  def draw(self, longitude: float, latitude: float, bearing: float, progress: float) -> np.ndarray:
    assert self.tracker is not None
    up = np.array([np.sin(np.radians(bearing)), np.cos(np.radians(bearing))])
    scale = model_map.METERS_PER_PIXEL / METERS_PER_PIXEL

    def to_car(points: np.ndarray) -> np.ndarray:
      return model_map.to_car(points, np.zeros(2), up) * scale

    points, starts, levels = self.roads_around(longitude, latitude, global_position(VIEW_AHEAD * up, [longitude, latitude]))
    distance = self.tracker.distance
    end = min(progress + 1.5 * AHEAD, distance[-1])
    first, last = np.searchsorted(distance, [progress - 100, end + 100])
    window = slice(max(int(first) - 1, 0), int(last) + 1)
    line, along = local_meters(self.route[window], [longitude, latitude]), distance[window]

    picture = np.zeros(model_map.PICTURE_SHAPE, dtype=np.uint8)
    if len(levels):
      picture[0] = model_map.draw(to_car(points), starts, levels)
    ahead = to_car(model_map.piece(line, along, progress, end))
    picture[1] = model_map.draw(ahead, np.array([0, len(ahead)]), np.array([255]))
    marks = np.empty((0, 2))
    change = next((c for c in self.changes if c[0] + model_map.PASSED > progress and c[1] != 'arrive'), None)
    if change is not None and change[0] < end:
      before, after = model_map.MARK_SPLIT
      marks = np.array([[max(progress, change[0] - before), min(end, change[0] + after)]])
      mark = to_car(model_map.piece(line, along, *marks[0]))
      picture[2] = model_map.draw(mark, np.array([0, len(mark)]), np.array([255]))
    return np.concatenate([model_map.pack(picture, np.zeros(model_map.NUMBERS_LEN, dtype=np.float32)),
                           model_map.pack_line(model_map.to_picture(ahead), (marks - progress) / METERS_PER_PIXEL)])

  def update(self, sm) -> tuple[np.ndarray, int] | None:
    """A frame as mapsd's, at another scale, and its timestamp. None when there is nothing to show."""
    if sm.updated['navRoute']:
      route = np.array([(c.longitude, c.latitude) for c in sm['navRoute'].coordinates], dtype=np.float64).reshape((-1, 2))
      if not np.array_equal(route, self.route):
        self.route = route
        self.start_route()
        self.changes = model_map.road_changes(sm['navRoute'].maneuvers, self.tracker.distance) if self.tracker is not None else []
    self.driven.update(sm['carState'].vEgo)
    self.updates += 1
    source = latest_gps_source(sm)
    now = time.monotonic()
    if self.updates % DRAW_PERIOD or self.tracker is None or source is None:
      return None

    gps = sm[source]
    progress, off_route = self.tracker.locate(gps.longitude, gps.latitude, gps.bearingDeg, gps.speed, self.driven.at_fix(sm.recv_time[source]))
    if off_route:
      if self.off_route_since is None:
        self.off_route_since = now
      elif now - self.off_route_since >= RELOCATE_SECONDS:
        self.start_route()
      return None
    self.off_route_since = None
    if sm['carState'].vEgo < MIN_SPEED or now < self.retry_at:
      return None

    try:
      if self.renderer is None or self.tiles is None or not self.tiles.current:
        self.close()
        self.tiles = CachedTiles()
        self.renderer = MapRenderer(PMTiles(self.tiles))
      moved = self.driven.since_fix(sm.recv_time[source])
      bearing = np.radians(gps.bearingDeg)
      longitude, latitude = global_position(moved * np.array([np.sin(bearing), np.cos(bearing)]), [gps.longitude, gps.latitude])
      return self.draw(longitude, latitude, gps.bearingDeg, min(progress + moved, self.tracker.distance[-1])), sm.logMonoTime[source]
    except OSError:  # mapsd did not cache the map yet
      self.close()
    self.retry_at = now + RETRY_SECONDS
    return None

  def close(self):
    if self.renderer is not None:
      self.renderer.archive.close()
    self.renderer, self.tiles = None, None
    self.big_roads.cache_clear()


def main():
  rk = Ratekeeper(UPDATE_FREQ, print_delay_threshold=None)
  sm = messaging.SubMaster(['gpsLocation', 'gpsLocationExternal', 'navRoute', 'carState'])
  wide_map = WideMap()
  server = VisionIpcServer('widemapd')
  server.create_buffers_with_sizes(VisionStreamType.VISION_STREAM_MAP, 4, model_map.SIZE, model_map.SIZE,
                                   FRAME_SIZE, model_map.SIZE, FRAME_SIZE)
  server.start_listener()
  try:
    while True:
      sm.update(0)
      try:
        frame = wide_map.update(sm)
      except Exception:  # it is only a picture: when this process stops, openpilot does not engage
        cloudlog.exception('widemapd.update_failed')
        wide_map.close()
        wide_map.retry_at = time.monotonic() + RETRY_SECONDS
        frame = None
      if frame is not None:
        image, timestamp = frame
        server.send(VisionStreamType.VISION_STREAM_MAP, image.tobytes(), rk.frame, timestamp, time.monotonic_ns())
      rk.keep_time()
  finally:
    wide_map.close()


if __name__ == '__main__':
  main()
