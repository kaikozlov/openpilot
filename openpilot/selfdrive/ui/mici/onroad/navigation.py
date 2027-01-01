import math
import re
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import numpy as np
import raylib_nb as rl

from msgq.visionipc import VisionIpcClient
from openpilot.cereal import log
from openpilot.cereal.visionipc import VisionStreamType
from openpilot.common.constants import CV
from openpilot.common.filter_simple import FirstOrderFilter
from openpilot.common.time_helpers import system_time_valid
from openpilot.selfdrive.navigation import model_map
from openpilot.selfdrive.navigation.destinations import stop_name
from openpilot.selfdrive.navigation.helpers import latest_gps_source
from openpilot.selfdrive.navigation.map_view import MapView, map_view
from openpilot.selfdrive.navigation.renderer import EGO, SIZE
from openpilot.selfdrive.navigation.widemapd import METERS_PER_PIXEL as WIDE_METERS_PER_PIXEL
from openpilot.selfdrive.ui.mici.onroad.maneuver_icon import STRAIGHT, Maneuver, get_maneuver, lane_extent, lane_texture, maneuver_texture
from openpilot.selfdrive.ui.mici.onroad.status import lerp_color
from openpilot.selfdrive.ui.onroad.cameraview import CONNECTION_RETRY_INTERVAL
from openpilot.selfdrive.ui.ui_state import ui_state
from openpilot.system.ui.lib.application import FontWeight, gui_app
from openpilot.system.ui.lib.text_measure import fit_text, measure_text_cached
from openpilot.system.ui.widgets import Widget

PANEL_WIDTH = 261
SLIM_WIDTH = 176  # with nothing to do for a while, for a larger road
MARGIN = 14
MISSING_SECONDS = 2  # without a map until the panel says so
MAX_COAST = 1.0  # seconds the map moves on by itself after a frame
MAP_PERIOD = 1 / 20  # seconds, as the camera's
MIN_TURN = 0.2  # degrees worth rotating the map for, which takes twice the time to draw

# The panel has three bands: the next maneuver, the map, the trip. Text is never over the map.
# What to do starts on the left edge, distances end on the right edge, the car and the arrival are on the center line.
TOP_ROW, TOP_SIZE = 7, 36  # the arrow or the lanes, and the distance
NAME_ROW, TEXT_SIZE = 44, 24
MAP_TOP = 72
TRIP_ROW = 200
ARRIVAL_ROW = 173  # when the trip row is too narrow for it
CAR_ABOVE = 20  # the first row of the trip
CAR_SIZE = 30
# A map covers the panel from 1.02. It zooms in for a maneuver.
FAR_ZOOM, NEAR_ZOOM = 1.04, 1.55  # of the model's map
NEAR_ZOOM_SPEED = 20  # m/s, slower than this
WIDE_SPEED, WIDE_SPEED_HYSTERESIS = 22, 4  # m/s, faster than this the wide map is shown
WIDE_ZOOM, WIDE_NEAR_ZOOM = 1.04, 1.55  # of the wide map
WIDE_NEAR_SECONDS = 17  # to a maneuver
NOW_DISTANCE = 25  # meters

# An instruction is quiet until it matters: within this time or distance of the maneuver
NEAR_SECONDS = 45
NEAR_DISTANCE = 250  # meters
SLIM_SECONDS = NEAR_SECONDS + 20  # to the maneuver for the panel to get slim, so it doesn't for a moment
SLIM_SPEED = 10  # m/s, to count with when slower
THEN_DISTANCE = 350  # meters from one maneuver to the next to show both

ARROW_INSET = 5  # of the arrow in its icon
LANE_GAP, MIN_LANE_SIZE = 12, 26
# under the turn signal of an alert, above the steering bar
PROMPT_Y, PROMPT_HEIGHT = 110, 44
PROMPT_SIZE, PROMPT_ROOM = 32, 150
MAX_STOPS = 5
ARRIVAL_HOLD = 45  # seconds the arrival can move before its minute does

STATUS_MAP_ALPHA = 0.3  # of the map under a status
USED_HOLD = 1.0  # seconds, a shorter gap in the route the model gets doesn't show

# a lane's directions, and the one to follow: '' for any, None if it's not one to be in
Lane = tuple[tuple[str, ...], str | None]

WHITE = rl.Color(255, 255, 255, 255)
QUIET = rl.Color(255, 255, 255, 150)
FAINT = rl.Color(255, 255, 255, 80)
SOFT = rl.Color(255, 255, 255, 190)
ACCENT = rl.Color(84, 160, 255, 255)  # as the route the model gets, lighter for the thin arrows

SHORT_WORDS = {'Street': 'St', 'Avenue': 'Ave', 'Boulevard': 'Blvd', 'Drive': 'Dr', 'Road': 'Rd', 'Highway': 'Hwy', 'Parkway': 'Pkwy', 'Freeway': 'Fwy',
               'Expressway': 'Expy', 'Turnpike': 'Tpke', 'Lane': 'Ln', 'Court': 'Ct', 'Place': 'Pl', 'Circle': 'Cir', 'Terrace': 'Ter', 'Mount': 'Mt'}
SHORT_DIRECTIONS = {'North': 'N', 'South': 'S', 'East': 'E', 'West': 'W', 'Northeast': 'NE', 'Northwest': 'NW', 'Southeast': 'SE', 'Southwest': 'SW'}


def format_distance(meters: float) -> str:
  """m / ft under 1000 m / 300 m, km / mi beyond."""
  if ui_state.is_metric:
    near, far, unit = f'{round(meters / 10) * 10} m' if meters < 995 else '', meters / 1000, 'km'
  else:
    near, far, unit = f'{round(meters * CV.METER_TO_FOOT / 50) * 50} ft' if meters < 300 else '', meters * CV.METER_TO_MILE, 'mi'
  return near or (f'{far:.1f} {unit}' if far < 9.95 else f'{far:.0f} {unit}')


def format_duration(seconds: float) -> str:
  minutes = max(1, round(seconds / 60))
  return f'{minutes} min' if minutes < 60 else f'{minutes // 60}h {minutes % 60:02}m'


@lru_cache(maxsize=64)
def short_name(name: str) -> str:
  """As on a road sign: E Kellogg Dr for East Kellogg Drive, I-5 N for I 5 North."""
  words = re.sub(r'\bI (?=\d)', 'I-', name).split()
  for i, word in enumerate(words):
    if i > 0 and word in SHORT_WORDS:
      words[i] = SHORT_WORDS[word]
    elif word in SHORT_DIRECTIONS and ((i == 0 and len(words) > 2) or 0 < i == len(words) - 1):
      words[i] = SHORT_DIRECTIONS[word]
  return ' '.join(words)


@lru_cache(maxsize=4)
def get_time_zone(name: str) -> ZoneInfo | None:
  try:
    return ZoneInfo(name) if name else None
  except (ZoneInfoNotFoundError, ValueError, OSError):
    return None


def with_alpha(color: rl.Color, alpha: float) -> rl.Color:
  return rl.Color(color.r, color.g, color.b, round(color.a * min(max(alpha, 0.0), 1.0)))


@lru_cache(maxsize=256)
def text_parts(text: str, size: int) -> tuple[list[tuple[str, int, float]], float]:
  """Parts of a figure with their size and x, units smaller than the numbers, and its width."""
  font = gui_app.font(FontWeight.SEMI_BOLD)
  parts, x = [], 0.0
  for part in re.findall(r'[^\W\d_]+|[^\sa-zA-Z]+', text):
    part_size = round(size * 0.66) if part.isalpha() and part != text else size
    parts.append((part, part_size, x))
    x += measure_text_cached(font, part, part_size).x + (6 if part == 'h' else 3)
  return parts, x - 3


def draw_figure(text: str, x: float, y: float, size: int, color: rl.Color):
  for part, part_size, part_x in text_parts(text, size)[0]:
    rl.draw_text_ex(gui_app.font(FontWeight.SEMI_BOLD), part, rl.Vector2(round(x + part_x), round(y + (size - part_size) * 0.86)), part_size, 0, color)


@lru_cache(maxsize=64)
def fit_figures(texts: tuple[str, ...], size: int, min_size: int, room: float) -> tuple[int, list[float]]:
  """The size for them to fit next to each other, and their widths."""
  while True:
    widths = [text_parts(text, size)[1] for text in texts]
    if size <= min_size or sum(widths) + 10 * (len(texts) - 1) <= room:
      return size, widths
    size -= 1


@lru_cache(maxsize=16)
def fit_lanes(lanes: tuple[Lane, ...], size: int, room: float) -> tuple[list[tuple[tuple[str, ...], str | None, float]], int, float]:
  """The lanes with their x, their size, and the width of all. The ones furthest from those to be in go when there are too many."""
  while True:
    for lane_size in range(size, MIN_LANE_SIZE - 1, -1):
      placed, x = [], 0.0
      for directions, follow in lanes:
        left, right = lane_extent(directions)
        placed.append((directions, follow, x))
        x += (right - left) * lane_size + LANE_GAP
      if x - LANE_GAP <= room or (len(lanes) <= 1 and lane_size == MIN_LANE_SIZE):
        return placed, lane_size, x - LANE_GAP
    active = [i for i, (_, follow) in enumerate(lanes) if follow is not None] or [0]
    lanes = lanes[1:] if active[0] >= len(lanes) - 1 - active[-1] else lanes[:-1]


def arrival_up(opened: float) -> float:
  """Whether the arrival has its own row: it leaves the trip row before the others get near."""
  return min(1.0, 3 * (1 - opened))


def _shade(width: int, height: int, trip: float) -> np.ndarray:
  """How black the map gets towards the edges of its band."""
  y, x = np.arange(height)[:, None], np.arange(width)[None]
  band = np.interp(y, [MAP_TOP - 4, MAP_TOP + 18], [1, 0]) + np.interp(y, [trip - 20, trip - 2], [0, 1])
  sides = np.interp(np.minimum(x, width - 1 - x), [0, 26], [1, 0]) ** 1.5
  return np.ascontiguousarray(np.round(255 * (1 - (1 - np.minimum(band, 1)) * (1 - sides))), dtype=np.uint8)


def _car_image(size: int) -> np.ndarray:
  """A white arrowhead with a black edge, as RGBA."""
  k = 4
  y, x = np.mgrid[:size * k, :size * k]
  x, y = (x + 0.5) / (size * k) * 2 - 1, (y + 0.5) / (size * k) * 2 - 1

  def arrow(grow: float) -> np.ndarray:  # inside both sides, above the notch at the back
    side = 0.62 * abs(x) / 0.44
    return ((side - (y + 0.68) * 0.62 / 0.72 - grow * 1.35 <= 0) & (y - 0.62 + 0.45 * (0.62 - abs(x)) - grow <= 0)).astype(float)

  edge, body = (arrow(grow).reshape(size, k, size, k).mean(axis=(1, 3)) for grow in (0.17, 0.0))
  rgba = np.zeros((size, size, 4))
  rgba[..., :3] = (body / np.maximum(edge, 1e-6))[..., None]
  rgba[..., 3] = edge
  return np.ascontiguousarray(np.round(255 * np.clip(rgba, 0, 1)), dtype=np.uint8)


class MapSource:
  """The latest map of a process that draws them."""

  def __init__(self, name: str, stale_seconds: float, meters_per_pixel: float | None = None):
    self._client = VisionIpcClient(name, VisionStreamType.VISION_STREAM_MAP, True)
    self._last_connect = 0.0
    self._stale_seconds = stale_seconds
    self._meters_per_pixel = meters_per_pixel
    self.view: MapView | None = None
    self.time = -math.inf  # of its frame
    self._data = b''
    self._used = False

  @property
  def ready(self) -> bool:
    return self.view is not None and 0 <= rl.get_time() - self.time < self._stale_seconds

  def update(self, detail: float, used: bool, driven: float) -> bool:
    """Whether there is a new map, or the one there is looks different now."""
    if self._receive():
      self.time = rl.get_time()
    elif used == self._used or not self.ready:
      return False
    self._used = used
    self.view = map_view(self._data, detail, used, driven / (self._meters_per_pixel or model_map.METERS_PER_PIXEL))
    if self._meters_per_pixel is not None:
      self.view.meters_per_pixel = self._meters_per_pixel
    return True

  def _receive(self) -> bool:
    if not self._client.is_connected():
      if rl.get_time() - self._last_connect < CONNECTION_RETRY_INTERVAL:
        return False
      self._last_connect = rl.get_time()
      if not self._client.connect(False) or not self._client.num_buffers:
        return False
    frame = self._client.recv(timeout_ms=0)
    if frame is None:
      return False
    if not self._client.timestamp_sof:  # without a usable map, mapsd publishes black frames with a zero timestamp
      self.time = -math.inf
      return False
    self._data = bytes(frame.data)
    return True


class NavigationPanel(Widget):
  """The next maneuver over the map mapsd draws for the model. It stays quiet until there is something to do."""

  def __init__(self):
    super().__init__()
    self._map = MapSource('mapsd', 3)
    self._wide_map = MapSource('widemapd', 2, WIDE_METERS_PER_PIXEL)
    self._map_seen = 0.0
    self._route_used_time = -math.inf
    self._driven = 0.0  # meters
    self._car = _car_image(CAR_SIZE)
    self._shade = np.empty((0, 0), dtype=np.uint8)
    self._shade_key: tuple | None = None
    self._canvas = np.empty((0, 0, 4), dtype=np.uint8)  # the map as it is on the screen
    self._drawn_at = -math.inf

    dt = 1 / gui_app.target_fps
    self._map_alpha = FirstOrderFilter(0.0, 0.15, dt)
    self._zoom = FirstOrderFilter(math.log(FAR_ZOOM), 0.4, dt)  # its logarithm, for an even pace
    self._zoomed = False
    self._wide = False
    self._attention = FirstOrderFilter(0.0, 0.25, dt)
    self._route_used = FirstOrderFilter(0.0, 0.1, dt)
    self._maneuver_id: tuple | None = None
    self._distance = 0.0
    self._near = False
    self._maneuver = STRAIGHT
    self._wide_panel = True
    self._opened = FirstOrderFilter(1.0, 0.13, dt)  # from slim to wide
    self._lanes: list[Lane] = []
    self._lanes_alpha = FirstOrderFilter(0.0, 0.15, dt)
    self._prompt_alpha = FirstOrderFilter(0.0, 0.1, dt)
    self._prompt_left = False
    self._arrival: datetime | None = None
    self._trip_length = 0.0  # meters, to the next stop
    self._destination: dict | None = None
    self._had_route = False
    self.touched = False  # a tap opens the trip
    self._touched = FirstOrderFilter(0.0, 0.03, dt)

    self._bold = gui_app.font(FontWeight.BOLD)
    self._semi_bold = gui_app.font(FontWeight.SEMI_BOLD)

  @property
  def routing(self) -> bool:
    return ui_state.sm.valid['navInstruction'] and ui_state.sm.alive['navInstruction']

  @property
  def map_ready(self) -> bool:
    return self._map.ready or self._wide_map.ready

  def _update_state(self):
    if ui_state.sm.alive['modelV2'] and ui_state.sm['modelV2'].navEnabled:
      self._route_used_time = rl.get_time()
    used = 0 <= rl.get_time() - self._route_used_time < USED_HOLD
    self._route_used.update(used)
    self._driven += max(ui_state.sm['carState'].vEgo, 0.0) / gui_app.target_fps
    if self._map.update(self._attention.x, used, self._driven) | self._wide_map.update(1.0, used, self._driven):
      self._drawn_at = max(self._drawn_at, rl.get_time() - MAP_PERIOD + 1 / gui_app.target_fps)  # drawn in the next frame, to spread the work
    if ui_state.nav_destination != self._destination:
      self._destination = ui_state.nav_destination
      self._had_route = False
      self._trip_length = 0.0
    if self.routing:
      self._update_instruction()
    else:
      self._near, self._arrival = False, None
    attention = self.routing and self._near and self._maneuver != STRAIGHT
    self._attention.update(attention)
    self._lanes_alpha.update(attention and len(self._lanes) > 0)

    if attention or self._status() is not None:
      self._wide_panel = True
    elif self._distance > max(NEAR_DISTANCE, SLIM_SECONDS * max(ui_state.sm['carState'].vEgo, SLIM_SPEED)):
      self._wide_panel = False
    self._opened.update(self._wide_panel)

  def _update_instruction(self):
    self._had_route = True
    instruction = ui_state.sm['navInstruction']
    self._trip_length = max(self._trip_length, instruction.distanceRemaining)
    distance = max(0.0, instruction.maneuverDistance)
    maneuver_id = (instruction.maneuverType, instruction.maneuverModifier, instruction.maneuverPrimaryText)
    if maneuver_id != self._maneuver_id or distance > self._distance + NEAR_DISTANCE:  # the next one can read the same
      self._maneuver_id, self._near = maneuver_id, False
    self._distance = distance
    # stays near while slowing down for it
    self._near = self._near or distance < max(NEAR_DISTANCE, NEAR_SECONDS * ui_state.sm['carState'].vEgo)
    self._maneuver = get_maneuver(instruction.maneuverType, instruction.maneuverModifier)
    if self._near:  # the last ones stay while they fade out
      self._lanes = self._get_lanes(instruction)

    arrival = datetime.now(UTC) + timedelta(seconds=max(0.0, instruction.timeRemaining))
    if self._arrival is None or abs((arrival - self._arrival).total_seconds()) > ARRIVAL_HOLD:
      self._arrival = arrival

  @staticmethod
  def _get_lanes(instruction) -> list[Lane]:
    return [(tuple(str(d) for d in lane.directions), str(lane.activeDirection).replace('none', '') if lane.active else None) for lane in instruction.lanes]

  @property
  def width(self) -> int:
    return round(SLIM_WIDTH + (PANEL_WIDTH - SLIM_WIDTH) * self._opened.x)

  def _render(self, rect):
    opened = min(max((rect.width - SLIM_WIDTH) / (PANEL_WIDTH - SLIM_WIDTH), 0.0), 1.0)
    attention = self._attention.x
    self._prompt_alpha.x = 0.0
    rl.begin_scissor_mode(int(rect.x), int(rect.y), int(rect.width), int(rect.height))
    self._draw_map(rect, attention, opened)
    if self.routing:
      self._draw_maneuver(rect, attention)
      self._draw_trip(rect, opened)
    if (status := self._status()) is not None:
      self._draw_status(rect, *status)
    if (touched := self._touched.update(self.touched)) > 0.02:
      rl.draw_rectangle_rec(rect, rl.Color(255, 255, 255, round(45 * touched)))
    rl.end_scissor_mode()

  @property
  def _meters_per_pixel(self) -> float:
    """Of the model's map."""
    return self._map.view.meters_per_pixel if self._map.view is not None else model_map.METERS_PER_PIXEL

  def _update_zoom(self, attention: float) -> float:
    """One zoom for each maneuver, held until it is done."""
    v_ego = ui_state.sm['carState'].vEgo
    self._wide = self._wide_map.ready and (v_ego > WIDE_SPEED - WIDE_SPEED_HYSTERESIS * self._wide or not self._map.ready)
    self._zoomed = attention > 0.5 and (self._zoomed or (self._distance < WIDE_NEAR_SECONDS * v_ego if self._wide else v_ego < NEAR_ZOOM_SPEED))
    if self._wide:
      zoom = (WIDE_NEAR_ZOOM if self._zoomed else WIDE_ZOOM) * self._meters_per_pixel / WIDE_METERS_PER_PIXEL
    else:
      zoom = NEAR_ZOOM if self._zoomed else FAR_ZOOM
    return math.exp(self._zoom.update(math.log(zoom)))

  def _draw_map(self, rect: rl.Rectangle, attention: float, opened: float):
    alpha = self._map_alpha.update(self.map_ready * (STATUS_MAP_ALPHA if self._status() is not None else 1.0))
    if self.map_ready or not self.routing:
      self._map_seen = rl.get_time()
    zoom = self._update_zoom(attention)
    if alpha < 1e-2:
      return
    if self._canvas.shape[1] != int(rect.width) or not 0 <= rl.get_time() - self._drawn_at < MAP_PERIOD - 1e-3:
      self._drawn_at = rl.get_time()
      self._update_canvas(int(rect.width), int(rect.height), zoom, 0.72 + 0.28 * attention, opened)
    height, width = self._canvas.shape[:2]
    rl.cpu.target_raylib()
    rl.cpu.blit(self._canvas, width, height, 4 * width, False, rl.Rectangle(0, 0, width, height), rect, rl.Vector2(0, 0), 0.0,
                rl.Color(255, 255, 255, round(255 * alpha)), False)

  def _update_canvas(self, width: int, height: int, zoom: float, light: float, opened: float):
    trip = TRIP_ROW - (TRIP_ROW - ARRIVAL_ROW) * arrival_up(opened) if self._arrival_text() else TRIP_ROW
    car = (width / 2, trip - CAR_ABOVE)
    if self._shade_key != (key := (width, height, round(trip))):
      self._shade_key = key
      self._shade = _shade(width, height, key[2])
    if self._canvas.shape[:2] != (height, width):
      self._canvas = np.empty((height, width, 4), dtype=np.uint8)
    self._canvas[:] = (0, 0, 0, 255)

    rl.cpu.target(self._canvas, width, height, 4 * width)
    alpha = 1.0  # from the wide map to the model's, as that gets to cover the panel
    if self._wide_map.ready:
      alpha = float(np.interp(zoom, [0.65, 0.98], [0, 1])) * self._map.ready
      if alpha < 1:
        self._draw_view(self._wide_map, car, zoom * WIDE_METERS_PER_PIXEL / self._meters_per_pixel, light, 1.0)
    if alpha > 0:
      self._draw_view(self._map, car, zoom, light, alpha)

    panel = rl.Rectangle(0, 0, width, height)
    rl.cpu.blit(self._shade, width, height, width, True, panel, panel, rl.Vector2(0, 0), 0.0, rl.BLACK, False)
    rl.cpu.blit(self._car, CAR_SIZE, CAR_SIZE, 4 * CAR_SIZE, False, rl.Rectangle(0, 0, CAR_SIZE, CAR_SIZE),
                rl.Rectangle(car[0] - CAR_SIZE / 2, car[1] - CAR_SIZE / 2, CAR_SIZE, CAR_SIZE), rl.Vector2(0, 0), 0.0, rl.WHITE, False)

  @staticmethod
  def _draw_view(source: MapSource, car: tuple[float, float], zoom: float, light: float, alpha: float):
    """A map around the car, to the canvas. There are a few maps a second: in between, the car drives on over the last one."""
    if (view := source.view) is None:
      return
    v_ego = max(ui_state.sm['carState'].vEgo, 0.0)
    since = min(max(rl.get_time() - source.time, 0.0), MAX_COAST)
    driven = v_ego * since / view.meters_per_pixel
    turned = math.degrees(ui_state.sm['controlsState'].curvature * v_ego * since)  # to the left
    level = round(255 * light)
    rl.cpu.blit(view.image, SIZE, SIZE, 4 * SIZE, False, rl.Rectangle(0, 0, SIZE, SIZE), rl.Rectangle(*car, SIZE * zoom, SIZE * zoom),
                rl.Vector2(EGO[0] * zoom, (EGO[1] - driven) * zoom), turned if abs(turned) > MIN_TURN else 0.0,
                rl.Color(level, level, level, round(255 * alpha)), True)

  @property
  def _accent(self) -> rl.Color:
    """Of what to do. The color of the route is mostly under the next maneuver when that is close, so this shows it too."""
    return lerp_color(WHITE, ACCENT, self._route_used.x)

  def _draw_way(self, x: float, y: float, room: float, size: int, attention: float, alpha: float) -> float:
    """The arrow, or the lanes instead when they are known. And how much room it takes."""
    lanes_alpha = self._lanes_alpha.x if self._lanes else 0.0
    if lanes_alpha < 0.98:
      icon = maneuver_texture(self._maneuver, 42)
      rl.draw_texture_pro(icon, rl.Rectangle(0, 0, icon.width, icon.height), rl.Rectangle(x - ARROW_INSET, y, size, size), rl.Vector2(0, 0), 0.0,
                          with_alpha(lerp_color(QUIET, self._accent, attention), alpha * (1 - lanes_alpha)))
    if lanes_alpha < 0.02:
      return size - ARROW_INSET

    lanes, lane_size, width = fit_lanes(tuple(self._lanes), size, room)
    alpha *= lanes_alpha
    for i, (directions, follow, left) in enumerate(lanes):
      if i > 0:
        line = rl.Rectangle(round(x + left - LANE_GAP / 2) - 1, y + 7, 2, size - 14)
        rl.draw_rectangle_rec(line, with_alpha(FAINT, 0.6 * alpha))
      position = rl.Vector2(round(x + left - lane_extent(directions)[0] * lane_size), y + (size - lane_size) / 2)
      if follow != '':
        rl.draw_texture_v(lane_texture(directions, lane_size), position, with_alpha(FAINT, alpha))
      if follow is not None:
        rl.draw_texture_v(lane_texture((follow,) if follow else directions, lane_size), position, with_alpha(self._accent, alpha))
    return width

  def _draw_maneuver(self, rect: rl.Rectangle, attention: float):
    maneuver = self._maneuver
    x, right = rect.x + MARGIN, rect.x + rect.width - MARGIN

    distance, color = self._distance_text, lerp_color(SOFT, WHITE, attention)
    width = text_parts(distance, TOP_SIZE)[1]
    draw_figure(distance, right - width, rect.y + TOP_ROW, TOP_SIZE, color)
    way = self._draw_way(x, rect.y + TOP_ROW, PANEL_WIDTH - 3 * MARGIN - width, TOP_SIZE, attention, 1.0)

    then = self._then(self._distance)
    if then is not None and attention > 0.5 and not (self._lanes and self._lanes_alpha.x > 0.02):
      size = measure_text_cached(self._semi_bold, 'then', 18)
      if x + way + 10 + size.x + 4 + 26 < right - width - 8:
        rl.draw_text_ex(self._semi_bold, 'then', rl.Vector2(x + way + 10, rect.y + TOP_ROW + 13), 18, 0, QUIET)
        rl.draw_texture_v(maneuver_texture(then, 26), rl.Vector2(x + way + 12 + size.x, rect.y + TOP_ROW + 7), SOFT)

    if maneuver[0] == 'arrive':
      destination = ui_state.nav_destination  # updated from another thread
      name = stop_name(destination) if destination is not None else ''
    else:
      name = short_name(ui_state.sm['navInstruction'].maneuverPrimaryText)
    # for the width the panel is going to have
    room = (PANEL_WIDTH if self._wide_panel else SLIM_WIDTH) - 2 * MARGIN
    if not self._wide_panel and (number := re.match(r'Exit [^:]+(?=: )', name)) and measure_text_cached(self._semi_bold, name, 20).x > room:
      name = number[0]
    name, size = fit_text(FontWeight.SEMI_BOLD, name, TEXT_SIZE, 20, room)
    rl.draw_text_ex(self._semi_bold, name, rl.Vector2(x, rect.y + NAME_ROW + (TEXT_SIZE - size) * 0.8), size, 0, lerp_color(QUIET, WHITE, attention))

  @property
  def _distance_text(self) -> str:
    return 'now' if self._distance < NOW_DISTANCE else format_distance(self._distance)

  def render_prompt(self, rect: rl.Rectangle, event: str, showing: bool):
    """The maneuver under the turn signal of a lane change alert, which covers the panel."""
    if event != 'laneChange':  # which comes after the one with the side
      self._prompt_left = event.endswith('Left')
    self._update_state()
    alpha = self._prompt_alpha.update(showing and self.routing)
    if alpha < 0.02 or not self.routing:
      return
    attention, text = self._attention.x, self._distance_text
    text_width = text_parts(text, PROMPT_SIZE)[1]
    with_lanes = self._lanes and self._lanes_alpha.x > 0.02
    way = fit_lanes(tuple(self._lanes), PROMPT_SIZE, PROMPT_ROOM)[2] if with_lanes else PROMPT_SIZE - ARROW_INSET
    width = way + text_width + 3 * MARGIN
    strip = rl.Rectangle(round(rect.x + 12 if self._prompt_left else rect.x + rect.width - width - 12), rect.y + PROMPT_Y, round(width), PROMPT_HEIGHT)
    rl.draw_rectangle_rounded(strip, 0.5, 10, rl.Color(0, 0, 0, round(215 * alpha)))
    y = strip.y + (strip.height - PROMPT_SIZE) / 2
    self._draw_way(strip.x + MARGIN, y, PROMPT_ROOM, PROMPT_SIZE, attention, alpha)
    draw_figure(text, strip.x + strip.width - MARGIN - text_width, y, PROMPT_SIZE, with_alpha(lerp_color(SOFT, WHITE, attention), alpha))

  def _then(self, distance: float) -> Maneuver | None:
    """The maneuver right after the next one."""
    if self._map.view is None or not self._map.ready:
      return None
    return next(((group, side) for meters, group, side in self._map.view.changes if 20 < meters - distance < THEN_DISTANCE), None)

  def _arrival_text(self) -> str:
    """On a clock at the destination, '' without one."""
    zone = get_time_zone(ui_state.sm['navInstruction'].timeZone)
    if self._arrival is None or zone is None or not system_time_valid():
      return ''
    at = (self._arrival + timedelta(seconds=30)).astimezone(zone)
    return f'{at:%H:%M}' if ui_state.is_metric else f'{at:%I:%M %p}'.lstrip('0')

  def _draw_trip(self, rect: rl.Rectangle, opened: float):
    """What is left to the next stop, when the car gets there, and how many stops come after it."""
    instruction = ui_state.sm['navInstruction']
    x, right, bottom = rect.x + MARGIN, rect.x + rect.width - MARGIN, rect.y + rect.height
    duration, distance = format_duration(max(0, instruction.timeRemaining)), format_distance(max(0, instruction.distanceRemaining))
    arrival = self._arrival_text()
    wide_size, _ = fit_figures((duration, *([arrival] if arrival else []), distance), TEXT_SIZE, 18, PANEL_WIDTH - 2 * MARGIN)
    slim_size, _ = fit_figures((duration, distance), TEXT_SIZE, 18, SLIM_WIDTH - 2 * MARGIN)
    size = min(wide_size, slim_size)  # the same at every width
    y = rect.y + TRIP_ROW + (TEXT_SIZE - size) * 0.8
    left_width, right_width = text_parts(duration, size)[1], text_parts(distance, size)[1]
    draw_figure(duration, x, y, size, SOFT)
    draw_figure(distance, right - right_width, y, size, SOFT)
    if arrival:  # goes down between them when there is room
      width = text_parts(arrival, size)[1]
      center = rect.x + (rect.width - width) / 2
      between = min(max(center, x + left_width + 8), right - right_width - 8 - width)
      up = arrival_up(opened)
      draw_figure(arrival, between + (center - between) * up, y - (TRIP_ROW - ARRIVAL_ROW) * up, size, WHITE)

    stops = min(ui_state.nav_stops_after, MAX_STOPS)  # as dots after the line to this one
    for i in range(stops):
      rl.draw_circle_v(rl.Vector2(right - 3 - 10 * i, bottom - 7), 3, SOFT)
    right -= 10 * stops + (2 if stops else 0)

    # how far along
    done = 1 - instruction.distanceRemaining / self._trip_length if self._trip_length > 0 else 0.0
    line = rl.Rectangle(x, bottom - 9, right - x, 4)
    rl.draw_rectangle_rounded(line, 1.0, 4, rl.Color(255, 255, 255, 45))
    line.width = max(line.height, line.width * min(max(done, 0.0), 1.0))
    rl.draw_rectangle_rounded(line, 1.0, 4, SOFT)

  def _status(self) -> tuple[str, str] | None:
    """What the panel is waiting on."""
    if latest_gps_source(ui_state.sm) is None:
      return 'no gps', 'needs a view of the sky'
    if not self.routing:
      offline = ui_state.sm['deviceState'].networkType == log.DeviceState.NetworkType.none
      return 'rerouting' if self._had_route else 'finding route', 'no signal' if offline else ''
    if rl.get_time() - self._map_seen > MISSING_SECONDS:
      return '', 'loading map' if ui_state.sm['carState'].vEgo > 3 else 'drive to see the map'
    return None

  def _draw_status(self, rect: rl.Rectangle, title: str, detail: str):
    y = rect.y + (MAP_TOP + TRIP_ROW) / 2 - (28 if title and detail else 14)
    for text, weight, max_size, color in ((title, FontWeight.BOLD, 32, WHITE), (detail, FontWeight.SEMI_BOLD, 22, QUIET)):
      if not text:
        continue
      text, size = fit_text(weight, text, max_size, 18, rect.width - 2 * MARGIN)
      font = gui_app.font(weight)
      measured = measure_text_cached(font, text, size)
      rl.draw_text_ex(font, text, rl.Vector2(rect.x + (rect.width - measured.x) / 2, y), size, 0, color)
      y += measured.y
