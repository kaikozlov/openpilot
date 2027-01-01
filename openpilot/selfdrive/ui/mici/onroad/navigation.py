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
from openpilot.selfdrive.ui.mici.onroad.maneuver_icon import STRAIGHT, Maneuver, get_maneuver, lane_texture, maneuver_texture
from openpilot.selfdrive.ui.mici.onroad.status import lerp_color
from openpilot.selfdrive.ui.onroad.cameraview import CONNECTION_RETRY_INTERVAL
from openpilot.selfdrive.ui.ui_state import ui_state
from openpilot.system.ui.lib.application import FontWeight, gui_app
from openpilot.system.ui.lib.text_measure import fit_text, measure_text_cached
from openpilot.system.ui.widgets import Widget

PANEL_WIDTH = 261
SLIM_WIDTH = 168  # with nothing to do for a while, for a larger road
MARGIN = 14
MISSING_SECONDS = 2  # without a map until the panel says so
MAX_COAST = 1.0  # seconds the map moves on by itself after a frame
MAP_PERIOD = 1 / 20  # seconds, as the camera's
MIN_TURN = 0.2  # degrees worth rotating the map for, which takes twice the time to draw

# of the car in the panel: slim, wide
CAR_X = (124, PANEL_WIDTH / 2)
CAR_Y = (152, 176)
LANES_CAR_DOWN = 8  # with lanes under the instruction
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

PROMPT_Y, PROMPT_HEIGHT = 143, 46  # between the text and the steering bar
MAX_LANES = 8
LANE_WIDTH, LANE_SIZE = 34, 30
LANES_HEIGHT = 38
NAME_LINE = 24
ARRIVAL_HOLD = 45  # seconds the arrival can move before its minute does

WHITE = rl.Color(255, 255, 255, 255)
QUIET = rl.Color(255, 255, 255, 150)
FAINT = rl.Color(255, 255, 255, 80)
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
def name_lines(name: str, room: float, two: bool) -> tuple[tuple[str, ...], int]:
  """On one line, or on two for a name that would get cut. And their size."""
  font = gui_app.font(FontWeight.SEMI_BOLD)
  words = name.split()
  if two and len(words) > 1 and measure_text_cached(font, name, 22).x > room:
    for size in range(24, 19, -1):
      count = next((n for n in range(len(words) - 1, 0, -1) if measure_text_cached(font, ' '.join(words[:n]), size).x <= room), 0)
      if count and (size == 20 or measure_text_cached(font, ' '.join(words[count:]), size).x <= room):
        return (' '.join(words[:count]), fit_text(FontWeight.SEMI_BOLD, ' '.join(words[count:]), size, size, room)[0]), size
  name, size = fit_text(FontWeight.SEMI_BOLD, name, 26, 22, room)
  return (name,), size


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
    part_size = round(size * 0.66) if part.isalpha() else size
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


def _shade(width: int, height: int, opened: float, header: float) -> np.ndarray:
  """How black the map gets towards the edges: under the text at the top and bottom, and into the camera and the end of the screen."""
  y, x = np.arange(height)[:, None], np.arange(width)[None]
  top = np.interp(y, [0, 70 + header, 112 + header], [0.94, 0.8, 0])
  bottom = np.interp(height - 1 - y, [0, 56 - 16 * opened, 84 - 14 * opened], [0.94, 0.8, 0])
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
    self._shade_key: tuple | None = None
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
    self._maneuver = STRAIGHT
    self._wide_panel = True
    self._opened = FirstOrderFilter(1.0, 0.13, dt)  # from slim to wide
    self._lanes: list[tuple[tuple[str, ...], str | None]] = []  # their directions, and the one to follow: '' for any
    self._lanes_alpha = FirstOrderFilter(0.0, 0.15, dt)
    self._header = FirstOrderFilter(0.0, 0.15, dt)  # pixels of lanes or a second line under the instruction
    self._prompt_alpha = FirstOrderFilter(0.0, 0.1, dt)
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
    if self._map.update(self._attention.x) | self._wide_map.update(1.0):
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
  def _get_lanes(instruction) -> list[tuple[tuple[str, ...], str | None]]:
    lanes = [(tuple(str(d) for d in lane.directions), str(lane.activeDirection).replace('none', '') if lane.active else None) for lane in instruction.lanes]
    if len(lanes) > MAX_LANES:  # the ones around those to be in
      active = [i for i, (_, follow) in enumerate(lanes) if follow is not None] or [0]
      first = min(max((active[0] + active[-1] + 1 - MAX_LANES) // 2, 0), len(lanes) - MAX_LANES)
      lanes = lanes[first:first + MAX_LANES]
    return lanes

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
    alpha = self._map_alpha.update(self.map_ready)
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
    car = (float(np.interp(opened, [0, 1], CAR_X)), float(np.interp(opened, [0, 1], CAR_Y)) + LANES_CAR_DOWN * self._lanes_alpha.x)
    if self._shade_key != (key := (width, height, round(self._header.x))):
      self._shade_key = key
      self._shade = _shade(width, height, opened, key[2])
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

  def _draw_maneuver(self, rect: rl.Rectangle, attention: float):
    maneuver, distance = self._maneuver, self._distance
    x, y, right = rect.x + MARGIN, rect.y + 8, rect.x + rect.width - MARGIN

    icon_size, distance_size = round(30 + 12 * attention), round(28 + 10 * attention)
    icon = maneuver_texture(maneuver, 42)
    rl.draw_texture_pro(icon, rl.Rectangle(0, 0, icon.width, icon.height), rl.Rectangle(x - 2, y, icon_size, icon_size), rl.Vector2(0, 0), 0.0,
                        lerp_color(QUIET, ACCENT, attention))
    text = self._distance_text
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
      name = short_name(ui_state.sm['navInstruction'].maneuverPrimaryText)
    # laid out for the width the panel is going to have
    room = (PANEL_WIDTH if self._wide_panel else SLIM_WIDTH) - 2 * MARGIN
    lines, name_size = name_lines(name, room, not self._wide_panel)
    for i, line in enumerate(lines):
      rl.draw_text_ex(self._semi_bold, line, rl.Vector2(x, y + icon_size + 1 + NAME_LINE * i), name_size, 0, lerp_color(QUIET, WHITE, attention))
    self._header.update(max(LANES_HEIGHT * (self._lanes_alpha.x > 0.5), NAME_LINE * (len(lines) - 1)))
    self._draw_lanes(x, y + icon_size + 35, PANEL_WIDTH - 2 * MARGIN, self._lanes_alpha.x)

  @property
  def _distance_text(self) -> str:
    return 'now' if self._distance < NOW_DISTANCE else format_distance(self._distance)

  def _draw_lanes(self, x: float, y: float, room: float, alpha: float):
    """Where they go, and in color the ones to be in."""
    if alpha < 0.02 or not self._lanes:
      return
    width = min(LANE_WIDTH, room / len(self._lanes))
    size = min(LANE_SIZE, int(width) - 2)
    for i, (directions, follow) in enumerate(self._lanes):
      if i > 0:
        rl.draw_rectangle_rec(rl.Rectangle(round(x + i * width) - 1, y + 5, 2, size - 10), with_alpha(FAINT, 0.6 * alpha))
      position = rl.Vector2(round(x + i * width + (width - size) / 2), y)
      if follow != '':
        rl.draw_texture_v(lane_texture(directions, size), position, with_alpha(FAINT, alpha))
      if follow is not None:
        rl.draw_texture_v(lane_texture((follow,) if follow else directions, size), position, with_alpha(ACCENT, alpha))

  def render_prompt(self, rect: rl.Rectangle, showing: bool):
    """The maneuver under a lane change alert, which covers the panel."""
    self._update_state()
    alpha = self._prompt_alpha.update(showing and self.routing)
    if alpha < 0.02 or not self.routing:
      return
    attention = self._attention.x
    text, size, icon_size = self._distance_text, 34, 36
    lanes_width = LANE_WIDTH * len(self._lanes) if self._lanes_alpha.x > 0.5 else 0
    text_size = measure_text_cached(self._bold, text, size)
    width = 12 + icon_size + 6 + text_size.x + (14 + lanes_width if lanes_width else 0) + 16
    strip = rl.Rectangle(round(rect.x + rect.width - width - 12), rect.y + PROMPT_Y, round(width), PROMPT_HEIGHT)
    rl.draw_rectangle_rounded(strip, 0.5, 10, rl.Color(0, 0, 0, round(215 * alpha)))
    icon = maneuver_texture(self._maneuver, 42)
    rl.draw_texture_pro(icon, rl.Rectangle(0, 0, icon.width, icon.height),
                        rl.Rectangle(strip.x + 12, strip.y + (strip.height - icon_size) / 2, icon_size, icon_size), rl.Vector2(0, 0), 0.0,
                        with_alpha(lerp_color(QUIET, ACCENT, attention), alpha))
    x = strip.x + 12 + icon_size + 6
    rl.draw_text_ex(self._bold, text, rl.Vector2(x, strip.y + (strip.height - text_size.y) / 2), size, 0, with_alpha(lerp_color(SOFT, WHITE, attention), alpha))
    if lanes_width:
      self._draw_lanes(x + text_size.x + 14, strip.y + (strip.height - LANE_SIZE) / 2, lanes_width, alpha)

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
    """What is left to the next stop and when it ends, and how many stops come after it."""
    instruction = ui_state.sm['navInstruction']
    x, right, bottom = rect.x + MARGIN, rect.x + rect.width - MARGIN, rect.y + rect.height
    duration, distance = format_duration(max(0, instruction.timeRemaining)), format_distance(max(0, instruction.distanceRemaining))
    arrival = self._arrival_text()
    stops = f'+{ui_state.nav_stops_after}' if ui_state.nav_stops_after else ''

    if (alpha := 2 * opened - 1) > 0.02:  # on one line
      figures = [(duration, SOFT), *([(arrival, WHITE)] if arrival else []), *([(stops, QUIET)] if stops else []), (distance, SOFT)]
      room = PANEL_WIDTH - 2 * MARGIN
      size, widths = fit_figures(tuple(text for text, _ in figures), 27, 18, room)
      gap, left = (right - x - sum(widths)) / (len(figures) - 1), x
      for (text, color), width in zip(figures, widths, strict=True):
        draw_figure(text, left, bottom - 13 - size, size, with_alpha(color, alpha))
        left += width + gap
    if (alpha := 1 - 2 * opened) > 0.02:  # the main one larger on a line above
      room = SLIM_WIDTH - 2 * MARGIN
      main, rest = (arrival, (duration, distance)) if arrival else (duration, (distance,))
      size, _ = fit_figures((main, stops) if stops else (main,), 34, 24, room)
      draw_figure(main, x, bottom - 36 - size, size, with_alpha(WHITE, alpha))
      if stops:
        draw_figure(stops, right - text_parts(stops, 22)[1], bottom - 36 - 24, 22, with_alpha(QUIET, alpha))
      size, widths = fit_figures(rest, 23, 16, room)
      draw_figure(rest[0], x, bottom - 12 - size, size, with_alpha(SOFT, alpha))
      if len(rest) > 1:
        draw_figure(rest[1], right - widths[1], bottom - 12 - size, size, with_alpha(SOFT, alpha))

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
    y = rect.y + rect.height / 2 - (28 if title and detail else 10)
    for text, weight, max_size, color in ((title, FontWeight.BOLD, 32, WHITE), (detail, FontWeight.SEMI_BOLD, 22, QUIET)):
      if not text:
        continue
      text, size = fit_text(weight, text, max_size, 18, rect.width - 2 * MARGIN)
      font = gui_app.font(weight)
      measured = measure_text_cached(font, text, size)
      rl.draw_text_ex(font, text, rl.Vector2(rect.x + (rect.width - measured.x) / 2, y), size, 0, color)
      y += measured.y
