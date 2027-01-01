#!/usr/bin/env python3
import json
import time
from collections.abc import Callable

import numpy as np
import requests

import openpilot.cereal.messaging as messaging
from openpilot.common.constants import CV
from openpilot.common.params import Params
from openpilot.common.realtime import Ratekeeper
from openpilot.common.swaglog import cloudlog
from openpilot.common.utils import atomic_write
from openpilot.selfdrive.navigation.destinations import nav_api, navigation_path, next_stop
from openpilot.selfdrive.navigation.helpers import DrivenDistance, latest_gps_source
from openpilot.selfdrive.navigation.route import RouteTracker, local_meters

UPDATE_FREQ = 10.0  # Hz; matches GPS cadence and avoids 1 Hz maneuverDistance lag
REROUTE_DISTANCE = 25.0  # meters from the destination, once reached, before the route ends
MANEUVER_TRANSITION_THRESHOLD = 15.0  # meters past maneuver anchor, matching training hold_past_m
REROUTE_TIME_MIN = 1.0  # seconds continuously off-route before triggering a reroute; mapsd hides the old route meanwhile
ROUTE_RESEND_PERIOD = 10.0  # seconds; a restarted mapsd gets the route within this
START_RESEND_PERIOD = 2.0  # seconds, for as long as mapsd can be starting
START_TIME = 30.0  # seconds
MAX_ROUTE_POINTS = 80000  # what fits in the queue of navRoute. one that doesn't aborts the process
RECOMPUTE_HOLD = 10.0  # seconds between route requests to one destination
RESUME_TIME = 3 * 60 * 60  # seconds a stored route is as good as a new one, after a stop on the way
STOP_RADIUS = 150.0  # meters from the destination where a parked car is at it, as in its parking lot
STOP_LEAVE_DISTANCE = 250.0  # meters from the destination, driving on from there
STOP_TIME = 30.0  # seconds standing still at the destination, longer than at most lights


def lane_direction(name: str) -> str:
  """Mapbox's 'slight right' as a cereal direction."""
  side = 'left' if 'left' in name or name == 'uturn' else 'right' if 'right' in name else ''
  return f'slight{side.capitalize()}' if 'slight' in name and side else side or ('straight' if name == 'straight' else 'none')


def get_lanes(banner: dict) -> list[dict]:
  """Where the lanes before a maneuver go, from left to right, and the ones to be in."""
  way = lane_direction(banner['primary'].get('modifier') or '')
  lanes = []
  for lane in (banner.get('sub') or {}).get('components') or []:
    if lane.get('type') != 'lane':
      continue
    directions = list(dict.fromkeys(lane_direction(name) for name in lane.get('directions') or []))
    active = bool(lane.get('active'))
    follow = []
    if active:  # which of its directions to follow is only given for routes without traffic
      given = lane_direction(lane.get('active_direction') or '')
      follow = [d for d in directions if d == given] or [d for d in directions if d == way] or \
               [d for d in directions if d.removeprefix('slight').lower() == way.removeprefix('slight').lower()] or \
               (directions if len(directions) == 1 else [])
    lanes.append({'directions': directions, 'active': active, 'activeDirection': follow[0] if follow else 'none'})
  return lanes


def get_time_zone(response: dict) -> str:
  """At the destination, '' if it is not known."""
  waypoints = response.get('waypoints') or response['routes'][0].get('waypoints') or [{}]
  return (waypoints[-1].get('time_zone') or {}).get('identifier') or ''


def set_speed_limits(steps: list[dict], maxspeed: list[dict]):
  """Add the limit in m/s from each coordinate of each step to the next, 0 if it is not known. They come for the whole leg."""
  first = 0
  for step in steps:
    count = len(step['geometry']['coordinates'])
    step['speedLimits'] = [(m.get('speed') or 0) * (CV.MPH_TO_MS if m.get('unit') == 'mph' else CV.KPH_TO_MS) for m in maxspeed[first:first + count]]
    first += count - 1  # a step starts with the last coordinate of the one before


def set_banner(instruction, banners, distance_to_maneuver, exits=''):
  """Fill the banner fields from the banner to show now: the last one still ahead of the ego, else the first."""
  if not banners:
    return
  banner = next((b for b in reversed(banners) if distance_to_maneuver < b['distanceAlongGeometry']), banners[0])
  instruction.showFull = distance_to_maneuver < banner['distanceAlongGeometry']
  primary = banner['primary']
  text = primary.get('text') or ''
  number = next((c.get('text') for c in primary.get('components') or [] if c.get('type') == 'exit-number'), None) or exits.split(';')[0].strip()
  instruction.maneuverPrimaryText = text if not number or f'exit {number}'.lower() in text.lower() else f'Exit {number}: {text}'.rstrip(': ')
  instruction.maneuverType = primary.get('type') or ''
  instruction.maneuverModifier = primary.get('modifier') or ''
  if banner.get('secondary') is not None:
    instruction.maneuverSecondaryText = banner['secondary']['text']
  if lanes := get_lanes(banner):
    instruction.lanes = lanes


class RouteEngine:
  def __init__(self, sm, pm, params=None, clock: Callable[[], float] = time.monotonic):
    self.sm = sm
    self.pm = pm
    self.params = params if params is not None else Params()
    self.clock = clock

    self.last_position = None  # (longitude, latitude)
    self.last_bearing = None
    self.last_speed = 0.0
    self.driven = DrivenDistance()
    self.driven_at_fix: float | None = None  # meters
    self.driven_since_fix = 0.0  # meters

    self.nav_destination = None
    self.step_idx = None
    self.route = None
    self.time_zone = ''  # at the destination
    self.route_geometry = None  # an (n, 2) array of (longitude, latitude) per step
    self.tracker: RouteTracker | None = None
    self.step_start_distances: np.ndarray | None = None
    self.step_end_distances: np.ndarray | None = None

    self.requested_destination = None  # of the last request, also when it failed
    self.recompute_hold_until = -np.inf
    self.off_route_since: float | None = None
    self.lost = False  # off the route, and no new one yet
    self.last_route_send = -np.inf
    self.started_at = self.clock()

    self.positioned = False  # had a fix since the car turned on
    self.stopped_since: float | None = None  # at the destination
    self.stopped_at = None  # the destination the car stood at

  def set_route(self, steps: list[dict], time_zone: str = ''):
    if sum(len(step['geometry']['coordinates']) for step in steps) > MAX_ROUTE_POINTS:
      raise ValueError('Route too long')
    self.route = steps
    self.time_zone = time_zone
    self.route_geometry = [np.array(step['geometry']['coordinates'], dtype=np.float64).reshape((-1, 2)) for step in self.route]
    self.step_idx = 0
    self.tracker = None
    self.step_start_distances = None
    self.step_end_distances = None
    self._ensure_tracker()

  def _ensure_tracker(self):
    if self.tracker is not None or self.route_geometry is None:
      return
    counts = [len(g) for g in self.route_geometry]
    coords = np.concatenate(self.route_geometry) if self.route_geometry else np.empty((0, 2))
    if len(coords) == 1:
      coords = np.repeat(coords, 2, axis=0)
    self.tracker = RouteTracker(coords)
    starts = np.cumsum([0, *counts[:-1]])
    ends = np.cumsum(counts) - 1
    self.step_start_distances = self.tracker.distance[np.minimum(starts, len(self.tracker.distance) - 1)]
    self.step_end_distances = self.tracker.distance[np.minimum(ends, len(self.tracker.distance) - 1)]

  def update(self):
    self.sm.update(0)

    self.driven.update(self.sm['carState'].vEgo)
    source = latest_gps_source(self.sm)
    if source is not None:
      gps = self.sm[source]
      self.last_position, self.last_bearing = (gps.longitude, gps.latitude), gps.bearingDeg
      self.last_speed = gps.speed
      self.driven_at_fix = self.driven.at_fix(self.sm.recv_time[source])
      self.driven_since_fix = self.driven.since_fix(self.sm.recv_time[source])
    route = self.route
    try:
      if source is not None:
        self.check_stop()
      self.recompute_route(gps_ok=source is not None)
      self.send_instruction()
    except Exception:
      cloudlog.exception("navd.failed_to_compute")
    # mapsd dedupes repeats, so a periodic resend is how a restarted mapsd gets the route
    now = self.clock()
    period = START_RESEND_PERIOD if now - self.started_at < START_TIME else ROUTE_RESEND_PERIOD
    if self.route is not route or (now - self.last_route_send) >= period:
      self.send_route()
      self.last_route_send = now

  def check_stop(self):
    """Go on to the next stop once the car was at this one. The end of the route is not always driven past: a stop can be across a parking lot."""
    assert self.last_position is not None
    first, self.positioned = not self.positioned, True
    destination = self.params.get("NavDestination")
    if destination is None:
      return
    position = (destination['longitude'], destination['latitude'])
    distance = float(np.linalg.norm(local_meters(self.last_position, position)))

    if self.stopped_at != position:
      self.stopped_at = None
    if distance > STOP_RADIUS or self.sm['carState'].vEgo > 0.5:
      self.stopped_since = None
    elif self.stopped_since is None:
      self.stopped_since = self.clock()
    elif self.clock() - self.stopped_since >= STOP_TIME:
      self.stopped_at = position

    # the car was turned off at the stop, or drives on from it
    if (first and distance <= STOP_RADIUS) or (self.stopped_at is not None and distance > STOP_LEAVE_DISTANCE):
      self.arrive()

  def arrive(self):
    cloudlog.warning("Destination reached")
    self.stopped_since, self.stopped_at = None, None
    next_stop(self.params)
    self.clear_route()

  def recompute_route(self, gps_ok: bool):
    if self.last_position is None:
      return

    destination = self.params.get("NavDestination")
    if destination is None:
      self.clear_route()
      self.requested_destination = None
      return
    new_destination = (destination['longitude'], destination['latitude'])
    if new_destination != self.requested_destination:  # the hold is for retries, not for a change of mind
      self.recompute_hold_until = -np.inf

    if self.route is None and self.requested_destination is None and self.restore_route(new_destination, RESUME_TIME):
      return  # and if the car is not on it, the next update gets a new one

    # Don't recompute when GPS drifts in tunnels
    if not gps_ok and self.step_idx is not None:
      return

    now = self.clock()
    recompute = self.should_recompute()
    if recompute and self.route is not None and self.stopped_at == new_destination:
      self.arrive()  # the car was at the stop, and off the route it is in the parking lot or driving on. don't send it back
      return
    if (recompute or new_destination != self.nav_destination) and now >= self.recompute_hold_until:
      self.recompute_hold_until = now + RECOMPUTE_HOLD
      self.calculate_route(new_destination)

  def calculate_route(self, destination):
    assert self.last_position is not None
    cloudlog.warning(f"Calculating route {self.last_position} -> {destination}")
    self.requested_destination = destination

    lang = self.params.get('LanguageSetting')
    if lang is not None:
      lang = lang.replace('main_', '')

    host, token = nav_api(self.params.get("DongleId"))
    params = {
      'access_token': token,
      'geometries': 'geojson',
      'overview': 'full',
      'steps': 'true',
      'banner_instructions': 'true',
      'alternatives': 'false',
      'annotations': 'maxspeed',
      'language': lang,
    }
    if self.last_bearing is not None:
      params['bearings'] = f"{(self.last_bearing + 360) % 360:.0f},90;"

    coords_str = ';'.join(f'{lon},{lat}' for lon, lat in (self.last_position, destination))
    url = host + '/directions/v5/mapbox/driving-traffic/' + coords_str
    try:
      resp = requests.get(url, params=params, timeout=10)
      if resp.status_code != 200:
        cloudlog.event("API request failed", status_code=resp.status_code, text=resp.text, error=True)
      resp.raise_for_status()

      response = resp.json()
      leg = response['routes'][0]['legs'][0]
      steps = leg['steps']
      set_speed_limits(steps, (leg.get('annotation') or {}).get('maxspeed') or [])
      self.set_route(steps, get_time_zone(response))
      self.nav_destination = destination
      self.lost = False
      self.off_route_since = None
      self.store_route(destination)
    except (requests.exceptions.RequestException, ValueError, LookupError):
      # there are long stretches without service: hold on to the route to this destination, for when the car is back on it
      cloudlog.exception("failed to get route")
      if self.nav_destination != destination:
        self.clear_route()
        self.restore_route(destination)
      else:
        self.lost = True
        self.tracker = None  # it can come back anywhere on the route
        self.step_idx = 0

  @property
  def stored_route(self):
    return navigation_path() / 'route.json'

  def store_route(self, destination):
    """For a car that turns on again without service."""
    try:
      self.stored_route.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
      with atomic_write(str(self.stored_route), overwrite=True) as f:
        json.dump({'destination': destination, 'steps': self.route, 'time_zone': self.time_zone}, f)
    except OSError:
      cloudlog.exception("failed to store route")

  def restore_route(self, destination, max_age: float = np.inf) -> bool:
    try:
      age = time.time() - self.stored_route.stat().st_mtime  # noqa: TID251
      stored = json.loads(self.stored_route.read_text())
      if tuple(stored['destination']) != destination or not (max_age == np.inf or 0 <= age < max_age):
        return False
      self.set_route(stored['steps'], stored.get('time_zone') or '')
      self.nav_destination = destination
      self.lost = True  # until the car is on it
      return True
    except (OSError, ValueError, LookupError, TypeError):
      return False

  def send_instruction(self):
    msg = messaging.new_message('navInstruction', valid=True)

    if self.step_idx is None or self.lost:
      msg.valid = False
      self.pm.send('navInstruction', msg)
      return

    assert self.route is not None and self.route_geometry is not None and self.last_position is not None
    self._ensure_tracker()
    assert self.tracker is not None and self.step_start_distances is not None and self.step_end_distances is not None

    progress = self.tracker.project(*self.last_position, driven=self.driven_at_fix) + self.driven_since_fix

    # Advance past maneuvers whose hold window has cleared before publishing the instruction.
    while self.step_idx + 1 < len(self.route) and (self.step_end_distances[self.step_idx] - progress) < -MANEUVER_TRANSITION_THRESHOLD:
      self.step_idx += 1
      self.recompute_hold_until = -np.inf

    # Check destination reached and driving away on the final approach/arrive step.
    on_final = self.step_idx == len(self.route) - 1 or self.step_end_distances[self.step_idx] >= self.step_end_distances[-1] - 1.0
    if on_final and self.nav_destination is not None and progress >= self.step_end_distances[-1] - 1.0:
      dist_to_dest = float(np.linalg.norm(local_meters(self.last_position, self.nav_destination)))
      if dist_to_dest > MANEUVER_TRANSITION_THRESHOLD:
        if dist_to_dest > REROUTE_DISTANCE:
          self.arrive()
          msg.valid = False
          self.pm.send('navInstruction', msg)
          return

    step = self.route[self.step_idx]
    step_start = float(self.step_start_distances[self.step_idx])
    step_end = float(self.step_end_distances[self.step_idx])
    distance_to_maneuver_along_geometry = float(step_end - progress)

    # Banner instructions are for the following maneuver step, don't use empty last step
    banner_step = step
    if not len(banner_step['bannerInstructions']) and self.step_idx == len(self.route) - 1:
      banner_step = self.route[max(self.step_idx - 1, 0)]

    # Current instruction
    msg.navInstruction.timeZone = self.time_zone
    msg.navInstruction.maneuverDistance = distance_to_maneuver_along_geometry
    following = self.route[self.step_idx + 1] if self.step_idx + 1 < len(self.route) else {}
    set_banner(msg.navInstruction, banner_step['bannerInstructions'], distance_to_maneuver_along_geometry, following.get('exits') or '')

    # Limit on the part of the step the car is on
    limits = step.get('speedLimits') or []
    first = sum(len(g) for g in self.route_geometry[:self.step_idx])
    along = int(np.searchsorted(self.tracker.distance[first:first + len(limits)], progress, side='right')) - 1
    if 0 <= along < len(limits):
      msg.navInstruction.speedLimit = limits[along]

    # Total remaining distance and time: the rest of this step, then every step after it
    step_len = step_end - step_start
    remaining = float(np.clip(distance_to_maneuver_along_geometry / step_len, 0.0, 1.0)) if step_len > 1e-6 else 0.0
    future = self.route[self.step_idx + 1:]
    msg.navInstruction.distanceRemaining = step['distance'] * remaining + sum(s['distance'] for s in future)
    msg.navInstruction.timeRemaining = step['duration'] * remaining + sum(s['duration'] for s in future)

    self.pm.send('navInstruction', msg)

  def send_route(self):
    coords = np.concatenate(self.route_geometry) if self.route_geometry is not None else np.empty((0, 2))
    msg = messaging.new_message('navRoute', valid=True)
    msg.navRoute.coordinates = [{'longitude': lon, 'latitude': lat} for lon, lat in coords.tolist()]
    if self.route is not None and self.route_geometry is not None:
      starts = np.cumsum([0, *(len(g) for g in self.route_geometry[:-1])]).tolist()
      maneuvers = [step.get('maneuver', {}) for step in self.route]
      msg.navRoute.maneuvers = [{'index': start, 'type': m.get('type') or '', 'modifier': m.get('modifier') or ''}
                                for start, m in zip(starts, maneuvers, strict=True)]
    self.pm.send('navRoute', msg)

  def clear_route(self):
    self.route = None
    self.time_zone = ''
    self.route_geometry = None
    self.step_idx = None
    self.nav_destination = None
    self.tracker = None
    self.step_start_distances = None
    self.step_end_distances = None
    self.off_route_since = None
    self.lost = False

  def should_recompute(self):
    if self.step_idx is None:
      return True

    assert self.route is not None and self.route_geometry is not None and self.last_position is not None
    # Don't recompute in last segment, assume destination is reached
    if self.step_idx == len(self.route) - 1 and not self.lost:
      return False

    self._ensure_tracker()
    assert self.tracker is not None
    progress, off_route = self.tracker.locate(*self.last_position, self.last_bearing or 0.0, self.last_speed, self.driven_at_fix)
    if progress >= self.tracker.distance[-1] - 1.0 and not self.lost:
      return False  # past the destination, however slowly: no way back to it
    now = self.clock()
    if off_route:
      if self.off_route_since is None:
        self.off_route_since = now
      return self.lost or (now - self.off_route_since) >= REROUTE_TIME_MIN - 1e-6
    self.off_route_since = None
    self.lost = False
    return False


def main():
  pm = messaging.PubMaster(['navInstruction', 'navRoute'])
  sm = messaging.SubMaster(['gpsLocation', 'gpsLocationExternal', 'carState'])

  rk = Ratekeeper(UPDATE_FREQ)
  route_engine = RouteEngine(sm, pm)
  while True:
    route_engine.update()
    rk.keep_time()


if __name__ == "__main__":
  main()
