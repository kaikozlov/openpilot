import threading
import time
from collections.abc import Callable

import raylib_nb as rl

from openpilot.cereal import log
from openpilot.common.filter_simple import FirstOrderFilter
from openpilot.common.params import UnknownKeyName
from openpilot.common.swaglog import cloudlog
from openpilot.selfdrive.navigation.destinations import MAX_RECENTS, Places, Stop, clear_trip, get_trip, nav_error, search, set_trip, stop_name
from openpilot.selfdrive.navigation.helpers import latest_gps_source
from openpilot.selfdrive.navigation.route import local_meters
from openpilot.selfdrive.ui.mici.onroad.navigation import format_distance, format_duration
from openpilot.selfdrive.ui.mici.widgets.dialog import BigInputDialog
from openpilot.selfdrive.ui.mici.widgets.row import GREEN, GREY, RED, WHITE, Row, RowScroller, icon_texture
from openpilot.selfdrive.ui.ui_state import device, ui_state
from openpilot.system.ui.lib.application import FontWeight, MousePos, gui_app
from openpilot.system.ui.lib.text_measure import fit_text, measure_text_cached
from openpilot.system.ui.widgets.nav_widget import NavWidget

ROUTE_TIME = 3  # seconds until the distance is of a new destination
SCREEN_TIMEOUT = 20  # seconds. picking a place takes longer than a look at the settings
MAX_SAVED = 12
MAX_RESULTS = 10
KEEP_SEARCH = 300  # seconds a text and its results are kept, for when the road got in between
MENU_HEIGHT = 72  # three rows fit on the screen


def car_position() -> tuple[float, float] | None:
  """(longitude, latitude) from GPS, else where the car was last."""
  if (source := latest_gps_source(ui_state.sm)) is not None:
    gps = ui_state.sm[source]
    return gps.longitude, gps.latitude
  try:
    if last := ui_state.params.get("LastGPSPosition"):
      with log.Event.from_bytes(last) as event:
        return event.gpsLocationExternal.longitude, event.gpsLocationExternal.latitude
  except (UnknownKeyName, ValueError):
    pass
  return None


def distance_to(stop: Stop, position: tuple[float, float] | None) -> str:
  """In a straight line, to tell search results apart."""
  if position is None:
    return ""
  east, north = local_meters([stop['longitude'], stop['latitude']], position)
  return "~" + format_distance(float((east ** 2 + north ** 2) ** 0.5))


def short_address(address: str) -> str:
  """The street and town tell two of a kind apart."""
  return ", ".join(address.split(", ")[:2])


def offline() -> bool:
  return ui_state.sm['deviceState'].networkType == log.DeviceState.NetworkType.none


class NavigationScreen(NavWidget):
  """Stays open for longer than other settings while driving."""

  def show_event(self):
    super().show_event()
    device.set_override_interactive_timeout(SCREEN_TIMEOUT)

  def hide_event(self):
    super().hide_event()
    if not isinstance(gui_app.get_active_widget(), NavigationScreen):
      device.set_override_interactive_timeout(None)


class NavigationList(NavigationScreen, RowScroller):
  pass


class Menu(NavigationList):
  """A few things to do, all in view."""

  def __init__(self, rows: list[tuple[str, str, Callable[[], None]]]):
    super().__init__()
    for title, detail, callback in rows:
      row = Row(title, detail, color=RED if title.startswith(("end", "remove")) else WHITE, height=MENU_HEIGHT)
      row.set_click_callback(callback)
      self._scroller.add_widget(row)


class SearchDialog(NavigationScreen, BigInputDialog):
  """Finds the places the car has been to while typing, and any other one with the button."""

  def __init__(self, places: Places, pick_callback: Callable[[dict], None], search_callback: Callable[[str], None]):
    super().__init__("where to?", auto_return_to_letters=" ")
    self._places = places
    self._pick_callback = pick_callback
    self._confirm_callback = lambda: search_callback(self._keyboard.text().strip())  # stays open under the results, to change the text
    self._text_valid = lambda text: bool(text.strip())
    self._found_for: str | None = None
    self._found: dict | None = None
    self._found_alpha = FirstOrderFilter(0.0, 0.05, 1 / gui_app.target_fps)
    self._found_icon = icon_texture('pin', 26)
    self._press_pos: MousePos | None = None
    self._changed_at = 0.0

  def show_event(self):
    super().show_event()
    if not self.is_kept:
      self.clear()
    self._found_for = None  # places can have changed

  @property
  def is_kept(self) -> bool:
    return bool(self._keyboard.text()) and time.monotonic() - self._changed_at <= KEEP_SEARCH

  def clear(self):
    self._keyboard.set_text("")

  def _update_state(self):
    super()._update_state()
    if (text := self._keyboard.text()) != self._found_for:
      self._found_for = text
      self._changed_at = time.monotonic()
      self._found = self._places.find(text)
    self._text_y = 15 - 11 * self._found_alpha.update(self._found is not None)

  def _found_rect(self) -> rl.Rectangle:
    left, right = self._top_left_button_rect, self._top_right_button_rect
    return rl.Rectangle(left.x + left.width, self._rect.y, right.x - left.x - left.width, left.height)

  def _handle_mouse_press(self, mouse_pos: MousePos):
    super()._handle_mouse_press(mouse_pos)
    self._press_pos = mouse_pos if rl.check_collision_point_rec(rl.Vector2(*mouse_pos), self._found_rect()) else None

  def _handle_mouse_release(self, mouse_pos: MousePos):
    super()._handle_mouse_release(mouse_pos)
    if self._press_pos is not None and self._found is not None and not self.is_dismissing and \
       abs(mouse_pos.x - self._press_pos.x) + abs(mouse_pos.y - self._press_pos.y) < 20:
      self._pick_callback(self._found)
    self._press_pos = None

  def _render(self, _):
    super()._render(_)
    if self._found is None or self._keyboard.get_candidate_character():
      return
    area = self._found_rect()
    y, alpha = area.y + 38, self._found_alpha.x
    if self.is_pressed and self._press_pos is not None:
      rl.draw_rectangle_rounded(rl.Rectangle(area.x - 4, y - 2, area.width, 32), 0.5, 6, rl.Color(255, 255, 255, 45))
    rl.draw_texture_v(self._found_icon, rl.Vector2(area.x, y + 1), rl.fade(GREEN, alpha))
    x, right = area.x + 31, area.x + area.width - 8
    name, size = fit_text(FontWeight.SEMI_BOLD, self._found['name'], 26, 24, right - x)
    rl.draw_text_ex(gui_app.font(FontWeight.SEMI_BOLD), name, rl.Vector2(x, y), size, 0, rl.fade(GREEN, alpha))
    x += measure_text_cached(gui_app.font(FontWeight.SEMI_BOLD), name, size).x + 10
    if right - x > 110 and (address := short_address(self._found.get('address', ''))):
      address, size = fit_text(FontWeight.ROMAN, address, 23, 23, right - x)
      rl.draw_text_ex(gui_app.font(FontWeight.ROMAN), address, rl.Vector2(x, y + 2), size, 0, rl.fade(GREY, alpha * GREY.a / 255))


class ResultsLayout(NavigationList):
  def __init__(self, pick_callback: Callable[[dict], None]):
    super().__init__()
    self._pick_callback = pick_callback
    self._status = Row(icon='search')
    self._status.set_visible(lambda: not self._results)
    self._status.set_click_callback(self._retry)
    self._rows = [Row() for _ in range(MAX_RESULTS)]
    for i, row in enumerate(self._rows):
      row.set_click_callback(lambda i=i: self._pick(self._results[i]))
      row.set_visible(lambda i=i: i < len(self._results))
    self._scroller.add_widgets([self._status, *self._rows])

    self._query = ""
    self._results: list[dict] = []
    self._answer: list[dict] | str | None = None  # from the search thread
    self._searching = False
    self._search_id = 0
    self._searched_at = 0.0
    self._position: tuple[float, float] | None = None

  def _pick(self, result: dict):
    self._pick_callback({'name': str(result['place_name']), 'stops': [result], 'address': result['address']})

  def _retry(self):
    if not self._searching:
      self.search(self._query)

  def search(self, query: str):
    if query == self._query and self._results and time.monotonic() - self._searched_at < KEEP_SEARCH:
      return  # still here
    self._query = query
    self._results = []
    self._answer = None
    self._searching = True
    self._searched_at = time.monotonic()
    self._search_id += 1
    self._position = car_position()
    dongle_id = ui_state.params.get("DongleId")
    destination = next(iter(get_trip(ui_state.params)), None)

    def run(search_id=self._search_id, position=self._position):
      answer: list[dict] | str
      try:
        answer = search(query, dongle_id, position, MAX_RESULTS, destination) or "nothing found"
      except Exception as e:
        answer = nav_error(e)
        cloudlog.error(f"navigation search failed: {type(e).__name__}, {answer}")
      if search_id == self._search_id:
        self._answer = answer

    threading.Thread(target=run, daemon=True).start()

  def _update_state(self):
    super()._update_state()
    answer, self._answer = self._answer, None
    if self._searching and answer is None:
      self._status.set_text("searching" + "." * (1 + int(rl.get_time() * 3) % 3), self._query)
    elif isinstance(answer, str):
      self._searching = False
      self._status.set_text(answer, "swipe down to change the search" if answer == "nothing found" else "tap to try again")
    elif answer:
      self._searching = False
      self._results = answer[:MAX_RESULTS]
      self._scroller.scroll_panel.set_offset(0.0)
      for i, (row, result) in enumerate(zip(self._rows, self._results, strict=False)):
        distance = distance_to(result, self._position) + (" back" if result.get('back') else "")  # why a nearer one comes later
        row.set_text(str(result['place_name']), short_address(str(result['address'])), distance)
        row.appear(0.05 * min(i, 3))


class StopsLayout(NavigationList):
  """The stops of the trip, to change them."""

  def __init__(self, trip: list[Stop], stop_callback: Callable[[int], None], end_callback: Callable[[], None]):
    super().__init__()
    for i, stop in enumerate(trip):
      row = Row(stop_name(stop), "going here" if i == 0 else f"stop {i + 1}", icon='pin')
      row.icon_color = GREEN if i == 0 else GREY
      row.set_click_callback(lambda i=i: stop_callback(i))
      self._scroller.add_widget(row)
    end = Row("end trip", color=RED)
    end.set_click_callback(end_callback)
    self._scroller.add_widget(end)


class NavigationLayoutMici(NavigationList):
  def __init__(self):
    super().__init__()
    self._go_callback: Callable[[], None] | None = None
    self._places = Places()
    self._shown_places: list[dict] = []
    self._trip: list[Stop] = []
    self._ended: list[Stop] = []  # to undo
    self._changed_at = -ROUTE_TIME
    self._last_refresh = 0

    self._undo_row = Row("trip ended", icon='undo')
    self._undo_row.set_visible(lambda: bool(self._ended) and not self._trip)
    self._undo_row.set_click_callback(lambda: self._set_trip(self._ended))
    self._trip_row = Row(icon='pin')
    self._trip_row.icon_color = GREEN
    self._trip_row.set_visible(lambda: bool(self._trip))
    self._trip_row.set_click_callback(self._open_trip)
    self._trip_row.set_action(self._end_trip, text="end", color=RED)
    self._search_row = Row("search", "address or place", icon='search')
    self._search_row.set_click_callback(lambda: gui_app.push_widget(self._search))

    self._place_rows = [Row() for _ in range(MAX_RECENTS + MAX_SAVED)]
    for i, row in enumerate(self._place_rows):
      row.set_visible(lambda i=i: i < len(self._shown_places))
      row.set_click_callback(lambda i=i: self._pick(self._shown_places[i]))
      row.set_long_press_callback(lambda i=i: self._open_place(self._shown_places[i]))

    self._scroller.add_widgets([self._undo_row, self._trip_row, self._search_row, *self._place_rows])
    self._results = ResultsLayout(self._pick)
    self._search = SearchDialog(self._places, self._pick, self._open_results)
    self._interrupted: NavigationScreen | None = None

  def set_go_callback(self, callback: Callable[[], None]):
    """Called with a new trip while driving, to get back to the road."""
    self._go_callback = callback

  def interrupt_search(self):
    """Before the road takes the screen."""
    self._interrupted = next((w for w in (self._results, self._search) if gui_app.widget_in_stack(w)), None)

  def resume_search(self):
    interrupted, self._interrupted = self._interrupted, None
    if interrupted is not None and self._search.is_kept:
      gui_app.push_widget(self)
      gui_app.push_widget(self._search)
      if interrupted is self._results:
        gui_app.push_widget(self._results)

  def show_event(self):
    super().show_event()
    self._interrupted = None
    self._ended = []
    self._refresh(places=True)

  def _refresh(self, places: bool = False):
    trip = get_trip(ui_state.params)
    if trip[:1] != self._trip[:1]:
      if self._trip:
        self._changed_at = rl.get_time()
      self._trip_row.appear()
    self._trip = trip
    if trip:
      more = f", +{len(trip) - 1} stop{'s' * (len(trip) > 2)}" if len(trip) > 1 else ""
      self._trip_row.set_text(stop_name(trip[0]), self._trip_detail() + more)
    if places:
      # those to keep first
      self._shown_places = sorted(self._places.load(), key=lambda p: not p.get('saved'))[:len(self._place_rows)]
      for i, (row, place) in enumerate(zip(self._place_rows, self._shown_places, strict=False)):
        stops = place['stops']
        row.set_text(place['name'], f"{len(stops)} stops, to {stop_name(stops[-1])}" if len(stops) > 1 else short_address(place.get('address', '')))
        self._show_star(i)

  def _trip_detail(self) -> str:
    if not ui_state.started:
      return "starts when you drive"
    if rl.get_time() - self._changed_at > ROUTE_TIME and ui_state.sm.valid['navInstruction'] and ui_state.sm.alive['navInstruction']:
      instruction = ui_state.sm['navInstruction']
      return f"{format_duration(instruction.timeRemaining)}, {format_distance(max(0, instruction.distanceRemaining))}"
    return "no signal" if offline() else "finding route"

  def _show_star(self, i: int):
    saved = self._shown_places[i].get('saved', False)
    self._place_rows[i].set_action(lambda: self._toggle_saved(i), icon='star' if saved else 'star_outline', color=WHITE if saved else GREY)

  def _toggle_saved(self, i: int):
    # it moves the next time this opens, not from under the finger
    place = self._shown_places[i]
    place['saved'] = not place.get('saved', False)
    self._places.set_saved(place, place['saved'])
    self._show_star(i)

  def _update_state(self):
    super()._update_state()
    if gui_app.frame - self._last_refresh > gui_app.target_fps // 2:
      self._last_refresh = gui_app.frame
      self._refresh()

  def _open_results(self, query: str):
    self._results.search(query)
    gui_app.push_widget(self._results)

  def _open_place(self, place: dict):
    def remove():
      self._places.remove_place(place)
      self._refresh(places=True)
      gui_app.pop_widgets_to(self)
    gui_app.push_widget(Menu([(f"go to {place['name']}", "", lambda: self._pick(place)), ("remove from this list", "", remove)]))

  def _open_trip(self):
    if len(self._trip) > 1:
      gui_app.push_widget(StopsLayout(self._trip, self._open_stop, self._end_trip))
    else:
      gui_app.push_widget(Menu([("end trip", f"to {stop_name(self._trip[0])}", self._end_trip),
                                ("add a stop on the way", "", lambda: gui_app.pop_widgets_to(self, lambda: gui_app.push_widget(self._search)))]))

  def _open_stop(self, i: int):
    trip = get_trip(ui_state.params)
    if i >= len(trip):
      return
    rest = trip[:i] + trip[i + 1:]
    rows: list[tuple[str, str, Callable[[], None]]] = []
    if i > 0:
      rows.append(("go here now", f"without {stop_name(trip[0])}" + (f" +{i - 1}" if i > 1 else ""), lambda: self._set_trip(trip[i:])))
      rows.append(("remove this stop", stop_name(trip[i]), lambda: self._change(rest)))
    elif rest:
      rows.append(("skip this stop", f"go on to {stop_name(rest[0])}", lambda: self._set_trip(rest)))
    if rows:
      gui_app.push_widget(Menu(rows))

  def _pick(self, place: dict):
    stops = [{key: stop[key] for key in ('latitude', 'longitude', 'place_name') if key in stop} for stop in place['stops']]
    self._places.add(place['name'], stops, address=place.get('address', ''))
    if trip := get_trip(ui_state.params):
      gui_app.push_widget(Menu([("stop here first", f"then {stop_name(trip[0])}", lambda: self._set_trip(stops + trip)),
                                ("go here instead", "ends the current trip", lambda: self._set_trip(stops)),
                                ("add to the end", f"after {stop_name(trip[-1])}", lambda: self._set_trip(trip + stops))]))
    else:
      self._set_trip(stops)

  def _end_trip(self):
    self._ended = get_trip(ui_state.params)
    if self._ended:
      self._undo_row.set_text("trip ended", f"tap to go on to {stop_name(self._ended[0])}")
      self._undo_row.appear()
    self._change([])

  def _set_trip(self, stops: list[Stop]):
    self._search.clear()
    self._change(stops, go=True)

  def _change(self, trip: list[Stop], go: bool = False):
    if trip:
      set_trip(ui_state.params, trip)
    else:
      clear_trip(ui_state.params)
    ui_state.update_params()
    self._refresh(places=True)
    self._scroller.scroll_panel.set_offset(0.0)
    if go and ui_state.started and self._go_callback is not None:
      self._go_callback()
    else:
      gui_app.pop_widgets_to(self)
