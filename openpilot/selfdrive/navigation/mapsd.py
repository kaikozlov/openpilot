#!/usr/bin/env python3
import itertools
import math
import os
import threading
import time
from contextlib import closing
from pathlib import Path

import numpy as np

import openpilot.cereal.messaging as messaging
from opendbc.car.structs import car
from msgq.visionipc import VisionIpcServer
from openpilot.cereal.visionipc import VisionStreamType
from openpilot.common.realtime import Ratekeeper
from openpilot.common.swaglog import cloudlog
from openpilot.selfdrive.modeld.helpers import model_nav_heading_half_window, model_nav_mode
from openpilot.selfdrive.navigation import model_map
from openpilot.selfdrive.navigation.helpers import CarCourse, DrivenDistance, latest_gps_source
from openpilot.selfdrive.navigation.pmtiles import PMTiles
from openpilot.selfdrive.navigation.renderer import SIZE, VIEW_RADIUS, MapRenderer, mercator, project
from openpilot.selfdrive.navigation.route import HEADING_HALF_WINDOW, RouteTracker, cumulative_distance, global_position, local_meters
from openpilot.selfdrive.navigation.tiles import RemoteTiles

GearShifter = car.CarState.GearShifter

RETRY_SECONDS = 10
RELOCATE_SECONDS = 10  # off the route
ROUTE_TIMEOUT = 60  # seconds without a word from navd, which can wait that long for a new route without service
PREFETCH_DISTANCE = 20000  # meters of route
MODEL_MAP_PERIOD = 4  # updates from one model_map to the next: the model reads them at 5 Hz, and they take longer to draw
MODEL_MAP_LEAD = 0.1  # seconds, half of that


def split_route(route: np.ndarray) -> list[np.ndarray]:
  """Parts of about PREFETCH_DISTANCE, from the start. Each starts at the point where the last one ends."""
  distance = cumulative_distance(route)
  cuts = np.unique(np.r_[0, np.searchsorted(distance, np.arange(PREFETCH_DISTANCE, distance[-1], PREFETCH_DISTANCE)), len(route) - 1])
  return [route[start:end + 1] for start, end in itertools.pairwise(cuts)]


class RoutePrefetch:
  """Caches the tiles of the rest of a long route in the background, while there is service."""
  def __init__(self, parts: list[np.ndarray], radius: float):
    self.parts = parts
    self.radius = radius
    self.stopped = threading.Event()
    threading.Thread(target=self._run, daemon=True).start()

  def _run(self):
    done = 0
    while not self.stopped.is_set() and done < len(self.parts):
      try:
        with closing(PMTiles(RemoteTiles())) as archive:
          renderer = MapRenderer(archive)
          while not self.stopped.is_set() and done < len(self.parts):
            renderer.prefetch(self.parts[done], self.radius)
            done += 1
      except Exception:
        cloudlog.exception('mapsd.prefetch_failed')
        self.stopped.wait(RETRY_SECONDS)

  def stop(self):
    self.stopped.set()


class MapsD:
  def __init__(self, heading_half_window: float | None = None, model_path: Path | None = None, nav_mode: str | None = None):
    self.nav_mode = model_nav_mode(model_path) if nav_mode is None else nav_mode
    self.model_map = self.nav_mode == model_map.NAV_MODE
    self.frame_size = (model_map.FRAME_SIZE if self.model_map else SIZE * SIZE) + model_map.LINE_SIZE
    self.period = MODEL_MAP_PERIOD if self.model_map else 1
    self.updates = 0
    self.course = CarCourse()
    self.v_ego = 0.0
    self.place: model_map.RoutePlace | None = None
    self.changes: list[model_map.RoadChange] = []
    self.renderer = None
    self.tracker = None
    self.route = np.empty((0, 2))
    self.prefetched = False
    self.prefetch: RoutePrefetch | None = None
    self.off_route_since: float | None = None
    self.retry_at = 0.0
    self.driven = DrivenDistance()
    self._explicit_window = heading_half_window
    self._model_path = model_path
    self._chestnut = False
    self.heading_half_window = self._resolve_heading_half_window(chestnut=False)

  def _resolve_heading_half_window(self, *, chestnut: bool) -> float:
    if self._explicit_window is not None:
      return float(self._explicit_window)
    env_w = os.getenv('MAPSD_HEADING_HALF_WINDOW')
    if env_w:
      return float(env_w)
    meta_w = model_nav_heading_half_window(self._model_path, chestnut=chestnut)
    if meta_w is not None:
      return meta_w
    return HEADING_HALF_WINDOW

  def start_route(self):
    """Progress along the route starts over: the car can be anywhere on it."""
    self.tracker = RouteTracker(self.route, self.heading_half_window) if len(self.route) >= 2 else None
    self.place = model_map.RoutePlace(self.tracker) if self.tracker is not None else None
    self.off_route_since = None

  def check_route(self, off_route: bool):
    """The tracker only looks around its last place. Without service there is no new route, and the car can come back to this one further on."""
    now = time.monotonic()
    if not off_route:
      self.off_route_since = None
    elif self.off_route_since is None:
      self.off_route_since = now
    elif now - self.off_route_since >= RELOCATE_SECONDS:
      self.start_route()

  def draw_model_map(self, gps, recv_time: float) -> np.ndarray | None:
    """The frame of model_map, at the car's own place and in its course. None without a usable map."""
    assert self.tracker is not None and self.place is not None and self.renderer is not None
    if self.course.degrees is None:
      return None
    _, off_route = self.tracker.locate(gps.longitude, gps.latitude, gps.bearingDeg, gps.speed, self.driven.at_fix(recv_time))
    # carry the fix to when the model reads the frame
    moved = self.driven.since_fix(recv_time) + max(self.v_ego, 0.0) * MODEL_MAP_LEAD
    ahead = moved * np.array([np.sin(np.radians(self.course.degrees)), np.cos(np.radians(self.course.degrees))])
    longitude, latitude = global_position(ahead, [gps.longitude, gps.latitude])
    s = self.place.update(longitude, latitude, self.course.degrees, self.driven.at_fix(recv_time) + moved)
    distance = self.tracker.distance
    self.check_route(off_route)
    if off_route or s >= distance[-1]:
      return None
    roads = self.renderer.roads_around(longitude, latitude)
    if roads is None:
      return None
    # the part of the route that can matter, in meters around the car
    first, last = np.searchsorted(distance, [s - 100, s + model_map.CHANGES_AHEAD + 100])
    window = slice(max(int(first) - 1, 0), int(last) + 1)
    line = local_meters(self.route[window], [longitude, latitude])
    along = model_map.path_distance(line)
    start, end = distance[window][[0, -1]]
    changes = [(float(np.interp(m, distance[window], along)), group, side) for m, group, side in self.changes if start <= m <= end]
    picture, numbers, line = model_map.model_map(np.zeros(2), self.course.degrees, roads, line, float(np.interp(s, distance[window], along)), changes)
    return np.concatenate([model_map.pack(picture, numbers), line]) if picture[0].any() and picture[1].any() else None

  def update(self, sm) -> tuple[np.ndarray, int] | None:
    """The map frame for the latest messages: black with a zero timestamp without a usable map, never stale. None when it is not time for one."""
    if self._explicit_window is None and self._model_path is None and 'modelV2' in sm.services and sm.seen.get('modelV2', False):
      chestnut = bool(sm['modelV2'].big)
      if chestnut != self._chestnut:
        self._chestnut = chestnut
        self.heading_half_window = self._resolve_heading_half_window(chestnut=chestnut)
        if self.tracker is not None:
          self.tracker.heading_half_window = self.heading_half_window
    if sm.updated['navRoute']:
      route = np.array([(c.longitude, c.latitude) for c in sm['navRoute'].coordinates], dtype=np.float64).reshape((-1, 2))
      if not np.array_equal(route, self.route):
        self.route = route
        self.start_route()
        self.changes = model_map.road_changes(sm['navRoute'].maneuvers, self.tracker.distance) if self.tracker is not None else []
        self.prefetched = False
    elif self.tracker is not None and time.monotonic() - sm.recv_time['navRoute'] > ROUTE_TIMEOUT:
      self.route = np.empty((0, 2))  # it may have been changed or ended since
      self.start_route()
    self.v_ego = sm['carState'].vEgo
    self.driven.update(self.v_ego)
    now = time.monotonic()
    source = latest_gps_source(sm)
    if self.model_map:
      yaw_rate = sm['deviceMotion'].angularVelocityDevice
      self.course.update(math.degrees(yaw_rate.z) if yaw_rate.valid else 0.0, self.v_ego)
      if source is not None and sm['carState'].gearShifter != GearShifter.reverse:
        self.course.fix(sm[source].bearingDeg, sm[source].speed, sm.recv_time[source])
    self.updates += 1
    if self.updates % self.period:
      return None
    try:
      if self.tracker is not None and now >= self.retry_at:
        if self.renderer is None:
          self.renderer = MapRenderer(PMTiles(RemoteTiles()))
        if not self.prefetched:
          # The tiles ahead are fetched first, and the rest of a long route while driving, so each render below is a cache hit.
          near, *rest = split_route(self.route)
          radius = model_map.ROADS_RADIUS if self.model_map else VIEW_RADIUS
          self.renderer.prefetch(near, radius)
          self.stop_prefetch()
          self.prefetch = RoutePrefetch(rest, radius) if rest else None
          self.prefetched = True
        if source is not None:
          gps = sm[source]
          if self.model_map:
            frame = self.draw_model_map(gps, sm.recv_time[source])
            return (frame, sm.logMonoTime[source]) if frame is not None else (np.zeros(self.frame_size, dtype=np.uint8), 0)
          # As in training, the map is centered on the route and headed along it, not at the GPS fix.
          progress, off_route = self.tracker.locate(gps.longitude, gps.latitude, gps.bearingDeg, gps.speed, self.driven.at_fix(sm.recv_time[source]))
          pose = self.tracker.pose(progress + self.driven.since_fix(sm.recv_time[source]))
          image, valid = self.renderer.render(*pose, self.route)
          self.check_route(off_route)
          if valid and not off_route:
            distance = self.tracker.distance
            window = slice(max(int(np.searchsorted(distance, progress)) - 1, 0), int(np.searchsorted(distance, progress + 2 * SIZE)) + 1)
            line = model_map.pack_line(project(mercator(self.route[window]), *pose), np.empty((0, 2)))
            return np.concatenate([image.ravel(), line]), sm.logMonoTime[source]
    except Exception:  # a failed fetch, or a corrupt cached tile
      cloudlog.exception('mapsd.render_failed')
      self.close()  # a changed archive needs a fresh reader
      self.retry_at = now + RETRY_SECONDS
    return np.zeros(self.frame_size, dtype=np.uint8), 0

  def stop_prefetch(self):
    if self.prefetch is not None:
      self.prefetch.stop()
      self.prefetch = None

  def close(self):
    self.stop_prefetch()
    if self.renderer is not None:
      self.renderer.archive.close()
    self.renderer = None
    self.prefetched = False


def main():
  rk = Ratekeeper(20.0)
  sm = messaging.SubMaster(['gpsLocation', 'gpsLocationExternal', 'navRoute', 'modelV2', 'carState', 'deviceMotion'],
                           ignore_alive=['modelV2'], ignore_avg_freq=['modelV2'], ignore_valid=['modelV2'])
  mapsd = MapsD()
  server = VisionIpcServer('mapsd')
  server.create_buffers_with_sizes(VisionStreamType.VISION_STREAM_MAP, 4, SIZE, SIZE, mapsd.frame_size, SIZE, mapsd.frame_size)
  server.start_listener()
  try:
    while True:
      sm.update(0)
      frame = mapsd.update(sm)
      if frame is not None:
        image, timestamp = frame
        server.send(VisionStreamType.VISION_STREAM_MAP, image.tobytes(), rk.frame, timestamp, time.monotonic_ns())
      rk.keep_time()
  finally:
    mapsd.close()


if __name__ == '__main__':
  main()
