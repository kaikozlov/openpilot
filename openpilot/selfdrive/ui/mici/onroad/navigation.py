import math
import re
from functools import lru_cache

import numpy as np
import raylib_nb as rl

from msgq.visionipc import VisionIpcClient
from openpilot.cereal import log
from openpilot.cereal.visionipc import VisionStreamType
from openpilot.common.constants import CV
from openpilot.common.filter_simple import FirstOrderFilter
from openpilot.selfdrive.navigation import model_map
from openpilot.selfdrive.navigation.destinations import stop_name
from openpilot.selfdrive.navigation.helpers import latest_gps_source
from openpilot.selfdrive.navigation.map_view import MapView, map_view
from openpilot.selfdrive.navigation.renderer import EGO, SIZE
from openpilot.selfdrive.navigation.widemapd import METERS_PER_PIXEL as WIDE_METERS_PER_PIXEL
from openpilot.selfdrive.ui.mici.onroad.maneuver_icon import STRAIGHT, Maneuver, get_maneuver, maneuver_texture
from openpilot.selfdrive.ui.mici.onroad.status import lerp_color
from openpilot.selfdrive.ui.onroad.cameraview import CONNECTION_RETRY_INTERVAL
from openpilot.selfdrive.ui.ui_state import ui_state
from openpilot.system.ui.lib.application import FontWeight, gui_app
from openpilot.system.ui.lib.text_measure import measure_text_cached
from openpilot.system.ui.widgets import Widget

PANEL_WIDTH = 261
MARGIN = 14
MISSING_SECONDS = 2  # without a map until the panel says so
MAX_COAST = 1.0  # seconds the map moves on by itself after a frame
MAP_PERIOD = 1 / 20  # seconds, as the camera's
MIN_TURN = 0.2  # degrees worth rotating the map for, which takes twice the time to draw

CAR_Y = 176  # of the car in the panel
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
THEN_DISTANCE = 350  # meters from one maneuver to the next to show both

WHITE = rl.Color(255, 255, 255, 255)
QUIET = rl.Color(255, 255, 255, 150)
SOFT = rl.Color(255, 255, 255, 190)
ACCENT = rl.Color(118, 240, 160, 255)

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


@lru_cache(maxsize=64)
def fit_text(weight: FontWeight, text: str, size: int, min_size: int, width: float) -> tuple[str, int]:
  """The text and its size to fit a width: smaller, then cut."""
  font = gui_app.font(weight)
  while size > min_size and measure_text_cached(font, text, size).x > width:
    size -= 1
  if measure_text_cached(font, text, size).x > width:
    while text and measure_text_cached(font, text + '...', size).x > width:
      text = text[:-1]
    text = text.rstrip() + '...'
  return text, size


def _shade(width: int, height: int) -> np.ndarray:
  """How black the map gets towards the edges: under the text at the top and bottom, and into the camera and the end of the screen."""
  y, x = np.arange(height)[:, None], np.arange(width)[None]
  top = np.interp(y, [0, 70, 112], [0.94, 0.8, 0])
  bottom = np.interp(height - 1 - y, [0, 40, 70], [0.94, 0.8, 0])
  sides = np.interp(np.minimum(x, width - 1 - x), [0, 26], [1, 0]) ** 1.5
  return np.ascontiguousarray(np.round(255 * (1 - (1 - top) * (1 - bottom) * (1 - sides))), dtype=np.uint8)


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

  @property
  def ready(self) -> bool:
    return self.view is not None and 0 <= rl.get_time() - self.time < self._stale_seconds

  def update(self, detail: float) -> bool:
    """Whether there is a new map."""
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
    self.view = map_view(frame.data, detail)
    if self._meters_per_pixel is not None:
      self.view.meters_per_pixel = self._meters_per_pixel
    self.time = rl.get_time()
    return True


class NavigationPanel(Widget):
  """The next maneuver over the map mapsd draws for the model. It stays quiet until there is something to do."""

  def __init__(self):
    super().__init__()
    self._map = MapSource('mapsd', 3)
    self._wide_map = MapSource('widemapd', 2, WIDE_METERS_PER_PIXEL)
    self._map_seen = 0.0
    self._car = _car_image(CAR_SIZE)
    self._shade = np.empty((0, 0), dtype=np.uint8)
    self._canvas = np.empty((0, 0, 4), dtype=np.uint8)  # the map as it is on the screen
    self._drawn_at = -math.inf

    dt = 1 / gui_app.target_fps
    self._map_alpha = FirstOrderFilter(0.0, 0.15, dt)
    self._zoom = FirstOrderFilter(math.log(FAR_ZOOM), 0.4, dt)  # its logarithm, for an even pace
    self._zoomed = False
    self._wide = False
    self._attention = FirstOrderFilter(0.0, 0.25, dt)
    self._maneuver_id: tuple | None = None
    self._distance = 0.0
    self._near = False
    self._trip_length = 0.0  # meters, to the next stop
    self._destination: dict | None = None
    self._had_route = False

    self._bold = gui_app.font(FontWeight.BOLD)
    self._semi_bold = gui_app.font(FontWeight.SEMI_BOLD)

  @property
  def routing(self) -> bool:
    return ui_state.sm.valid['navInstruction'] and ui_state.sm.alive['navInstruction']

  @property
  def map_ready(self) -> bool:
    return self._map.ready or self._wide_map.ready

  def _update_state(self):
    if self._map.update(self._attention.x) | self._wide_map.update(1.0):
      self._drawn_at = max(self._drawn_at, rl.get_time() - MAP_PERIOD + 1 / gui_app.target_fps)  # drawn in the next frame, to spread the work
    if ui_state.nav_destination != self._destination:
      self._destination = ui_state.nav_destination
      self._had_route = False
      self._trip_length = 0.0
    if not self.routing:
      return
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

  def _render(self, rect):
    rl.begin_scissor_mode(int(rect.x), int(rect.y), int(rect.width), int(rect.height))
    maneuver = STRAIGHT
    if self.routing:
      instruction = ui_state.sm['navInstruction']
      maneuver = get_maneuver(instruction.maneuverType, instruction.maneuverModifier)
    attention = self._attention.update(self.routing and self._near and maneuver != STRAIGHT)

    self._draw_map(rect, attention)
    if self.routing:
      self._draw_maneuver(rect, maneuver, attention)
      self._draw_trip(rect)
    if (status := self._status()) is not None:
      self._draw_status(rect, *status)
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

  def _draw_map(self, rect: rl.Rectangle, attention: float):
    alpha = self._map_alpha.update(self.map_ready)
    if self.map_ready or not self.routing:
      self._map_seen = rl.get_time()
    zoom = self._update_zoom(attention)
    if alpha < 1e-2:
      return
    if self._canvas.size == 0 or not 0 <= rl.get_time() - self._drawn_at < MAP_PERIOD - 1e-3:
      self._drawn_at = rl.get_time()
      self._update_canvas(int(rect.width), int(rect.height), zoom, 0.72 + 0.28 * attention)
    height, width = self._canvas.shape[:2]
    rl.cpu.target_raylib()
    rl.cpu.blit(self._canvas, width, height, 4 * width, False, rl.Rectangle(0, 0, width, height), rect, rl.Vector2(0, 0), 0.0,
                rl.Color(255, 255, 255, round(255 * alpha)), False)

  def _update_canvas(self, width: int, height: int, zoom: float, light: float):
    if self._shade.shape != (height, width):
      self._shade = _shade(width, height)
      self._canvas = np.empty((height, width, 4), dtype=np.uint8)
    self._canvas[:] = (0, 0, 0, 255)

    rl.cpu.target(self._canvas, width, height, 4 * width)
    alpha = 1.0  # from the wide map to the model's, as that gets to cover the panel
    if self._wide_map.ready:
      alpha = float(np.interp(zoom, [0.65, 0.98], [0, 1])) * self._map.ready
      if alpha < 1:
        self._draw_view(self._wide_map, width, zoom * WIDE_METERS_PER_PIXEL / self._meters_per_pixel, light, 1.0)
    if alpha > 0:
      self._draw_view(self._map, width, zoom, light, alpha)

    panel = rl.Rectangle(0, 0, width, height)
    rl.cpu.blit(self._shade, width, height, width, True, panel, panel, rl.Vector2(0, 0), 0.0, rl.BLACK, False)
    rl.cpu.blit(self._car, CAR_SIZE, CAR_SIZE, 4 * CAR_SIZE, False, rl.Rectangle(0, 0, CAR_SIZE, CAR_SIZE),
                rl.Rectangle(width / 2 - CAR_SIZE / 2, CAR_Y - CAR_SIZE / 2, CAR_SIZE, CAR_SIZE), rl.Vector2(0, 0), 0.0, rl.WHITE, False)

  @staticmethod
  def _draw_view(source: MapSource, width: int, zoom: float, light: float, alpha: float):
    """A map around the car, to the canvas. There are a few maps a second: in between, the car drives on over the last one."""
    if (view := source.view) is None:
      return
    v_ego = max(ui_state.sm['carState'].vEgo, 0.0)
    since = min(max(rl.get_time() - source.time, 0.0), MAX_COAST)
    driven = v_ego * since / view.meters_per_pixel
    turned = math.degrees(ui_state.sm['controlsState'].curvature * v_ego * since)  # to the left
    level = round(255 * light)
    rl.cpu.blit(view.image, SIZE, SIZE, 4 * SIZE, False, rl.Rectangle(0, 0, SIZE, SIZE), rl.Rectangle(width / 2, CAR_Y, SIZE * zoom, SIZE * zoom),
                rl.Vector2(EGO[0] * zoom, (EGO[1] - driven) * zoom), turned if abs(turned) > MIN_TURN else 0.0,
                rl.Color(level, level, level, round(255 * alpha)), True)

  def _draw_maneuver(self, rect: rl.Rectangle, maneuver: Maneuver, attention: float):
    instruction = ui_state.sm['navInstruction']
    distance = max(0.0, instruction.maneuverDistance)
    x, y, right = rect.x + MARGIN, rect.y + 8, rect.x + rect.width - MARGIN

    icon_size, distance_size = round(30 + 12 * attention), round(28 + 10 * attention)
    icon = maneuver_texture(maneuver, 42)
    rl.draw_texture_pro(icon, rl.Rectangle(0, 0, icon.width, icon.height), rl.Rectangle(x - 2, y, icon_size, icon_size), rl.Vector2(0, 0), 0.0,
                        lerp_color(QUIET, ACCENT, attention))
    text = 'now' if distance < NOW_DISTANCE else format_distance(distance)
    text_x = x + icon_size + 5
    size = measure_text_cached(self._bold, text, distance_size)
    rl.draw_text_ex(self._bold, text, rl.Vector2(text_x, y + (icon_size - size.y) / 2), distance_size, 0, lerp_color(SOFT, WHITE, attention))

    then = self._then(distance)
    if then is not None and attention > 0.5:
      icon = maneuver_texture(then, 28)
      rl.draw_texture_v(icon, rl.Vector2(right - icon.width, y + (icon_size - icon.height) / 2), SOFT)
      size = measure_text_cached(self._semi_bold, 'then', 20)
      if right - icon.width - 4 - size.x > text_x + measure_text_cached(self._bold, text, distance_size).x + 8:
        rl.draw_text_ex(self._semi_bold, 'then', rl.Vector2(right - icon.width - 4 - size.x, y + (icon_size - size.y) / 2), 20, 0, QUIET)

    if maneuver[0] == 'arrive':
      destination = ui_state.nav_destination  # updated from another thread
      name = stop_name(destination) if destination is not None else ''
    else:
      name = short_name(instruction.maneuverPrimaryText)
    if name:
      name, name_size = fit_text(FontWeight.SEMI_BOLD, name, 26, 22, right - x)
      rl.draw_text_ex(self._semi_bold, name, rl.Vector2(x, y + icon_size + 1), name_size, 0, lerp_color(QUIET, WHITE, attention))

  def _then(self, distance: float) -> Maneuver | None:
    """The maneuver right after the next one."""
    if self._map.view is None or not self._map.ready:
      return None
    return next(((group, side) for meters, group, side in self._map.view.changes if 20 < meters - distance < THEN_DISTANCE), None)

  def _draw_trip(self, rect: rl.Rectangle):
    """What is left to the next stop, and how many stops come after it."""
    instruction = ui_state.sm['navInstruction']
    x, right, y = rect.x + MARGIN, rect.x + rect.width - MARGIN, rect.y + rect.height - 41
    duration, distance = format_duration(max(0, instruction.timeRemaining)), format_distance(max(0, instruction.distanceRemaining))
    rl.draw_text_ex(self._semi_bold, duration, rl.Vector2(x, y), 26, 0, SOFT)
    width = measure_text_cached(self._semi_bold, distance, 26).x
    rl.draw_text_ex(self._semi_bold, distance, rl.Vector2(right - width, y), 26, 0, SOFT)
    if ui_state.nav_stops_after:
      stops = f'+{ui_state.nav_stops_after}'
      left = x + measure_text_cached(self._semi_bold, duration, 26).x
      size = measure_text_cached(self._semi_bold, stops, 20)
      rl.draw_text_ex(self._semi_bold, stops, rl.Vector2((left + right - width - size.x) / 2, y + 4), 20, 0, QUIET)

    # how far along
    done = 1 - instruction.distanceRemaining / self._trip_length if self._trip_length > 0 else 0.0
    line = rl.Rectangle(x, rect.y + rect.height - 9, right - x, 4)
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
    y = rect.y + rect.height / 2 - (28 if title and detail else 10)
    for text, weight, max_size, color in ((title, FontWeight.BOLD, 32, WHITE), (detail, FontWeight.SEMI_BOLD, 22, QUIET)):
      if not text:
        continue
      text, size = fit_text(weight, text, max_size, 18, rect.width - 2 * MARGIN)
      font = gui_app.font(weight)
      measured = measure_text_cached(font, text, size)
      rl.draw_text_ex(font, text, rl.Vector2(rect.x + (rect.width - measured.x) / 2, y), size, 0, color)
      y += measured.y
