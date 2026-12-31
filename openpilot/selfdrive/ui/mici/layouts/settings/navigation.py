import threading
from collections.abc import Callable

import raylib_nb as rl

from openpilot.cereal import log
from openpilot.common.params import UnknownKeyName
from openpilot.common.swaglog import cloudlog
from openpilot.selfdrive.navigation.destinations import MAX_RECENTS, Places, Stop, clear_trip, get_trip, nav_error, next_stop, search, set_trip, stop_name
from openpilot.selfdrive.navigation.helpers import latest_gps_source
from openpilot.selfdrive.navigation.route import local_meters
from openpilot.selfdrive.ui.mici.onroad.navigation import format_distance, format_duration
from openpilot.selfdrive.ui.mici.widgets.button import BigButton, GreyBigButton
from openpilot.selfdrive.ui.mici.widgets.dialog import BigInputDialog
from openpilot.selfdrive.ui.ui_state import device, ui_state
from openpilot.system.ui.lib.application import gui_app
from openpilot.system.ui.widgets.scroller import NavScroller

ROUTE_TIME = 3  # seconds until the distance is of a new destination
SCREEN_TIMEOUT = 20  # seconds. picking a place takes longer than a look at the settings
MAX_SAVED = 12
MAX_RESULTS = 6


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
  if position is None:
    return ""
  east, north = local_meters([stop['longitude'], stop['latitude']], position)
  return format_distance(float((east ** 2 + north ** 2) ** 0.5))


class TripButton(BigButton):
  """Where the car is going, and how far it is."""

  def __init__(self):
    super().__init__("", " ")
    self._destination: Stop | None = None
    self._changed_at = -ROUTE_TIME

  def _get_label_font_size(self):
    return 42

  def refresh(self, trip: list[Stop]):
    if trip[0] != self._destination:
      if self._destination is not None:
        self._changed_at = rl.get_time()
      self._destination = trip[0]
      self.set_text(stop_name(trip[0]))
    details = []
    if ui_state.started and rl.get_time() - self._changed_at > ROUTE_TIME and ui_state.sm.valid['navInstruction'] and ui_state.sm.alive['navInstruction']:
      instruction = ui_state.sm['navInstruction']
      details.append(f"{format_duration(instruction.timeRemaining)}, {format_distance(max(0, instruction.distanceRemaining))}")
    if len(trip) > 1:
      details.append(f"then {stop_name(trip[1])}" + (f" +{len(trip) - 2}" if len(trip) > 2 else ""))
    self.set_value("\n".join(details) or "going here")


class NavigationScroller(NavScroller):
  """Stays open for longer than other settings while driving."""

  def show_event(self):
    super().show_event()
    device.set_override_interactive_timeout(SCREEN_TIMEOUT)

  def hide_event(self):
    super().hide_event()
    if not isinstance(gui_app.get_active_widget(), NavigationScroller):
      device.set_override_interactive_timeout(None)


class WhenLayout(NavigationScroller):
  """With a trip under way: go to a new place before it, instead of it, or after it."""

  def __init__(self, pick_callback: Callable[[list[Stop]], None]):
    super().__init__()
    self._pick_callback = pick_callback
    self._stops: list[Stop] = []
    self._first_btn = BigButton("stop first")
    self._instead_btn = BigButton("go instead")
    self._last_btn = BigButton("add to end")
    self._first_btn.set_click_callback(lambda: self._pick(self._stops + get_trip(ui_state.params)))
    self._instead_btn.set_click_callback(lambda: self._pick(self._stops))
    self._last_btn.set_click_callback(lambda: self._pick(get_trip(ui_state.params) + self._stops))
    self._scroller.add_widgets([self._first_btn, self._instead_btn, self._last_btn])

  def set_stops(self, stops: list[Stop], trip: list[Stop]):
    self._stops = stops
    self._first_btn.set_value(f"then {stop_name(trip[0])}")
    self._instead_btn.set_value("ends the current trip")
    self._last_btn.set_value(f"after {stop_name(trip[-1])}")

  def _pick(self, stops: list[Stop]):
    self._pick_callback(stops)


class ResultsLayout(NavigationScroller):
  def __init__(self, pick_callback: Callable[[str, list[Stop]], None]):
    super().__init__()
    self._pick_callback = pick_callback
    self._status = GreyBigButton("searching...", "")
    self._buttons = [BigButton("", " ") for _ in range(MAX_RESULTS)]
    for i, button in enumerate(self._buttons):
      button.set_click_callback(lambda i=i: self._pick_callback(str(self._results[i]['place_name']), [self._results[i]]))
      button.set_visible(lambda i=i: i < len(self._results))
    self._status.set_visible(lambda: not self._results)
    self._scroller.add_widgets([self._status, *self._buttons])

    self._results: list[dict] = []
    self._answer: list[dict] | str | None = None  # from the search thread
    self._search_id = 0

  def search(self, query: str):
    self._results = []
    self._answer = None
    self._search_id += 1
    self._status.set_text("searching...")
    self._status.set_value(query)
    self._position = car_position()
    dongle_id = ui_state.params.get("DongleId")

    def run(search_id=self._search_id, position=self._position):
      answer: list[dict] | str
      try:
        answer = search(query, dongle_id, position, MAX_RESULTS) or "nothing found"
      except Exception as e:
        answer = nav_error(e)
        cloudlog.error(f"navigation search failed: {type(e).__name__}, {answer}")
      if search_id == self._search_id:
        self._answer = answer

    threading.Thread(target=run, daemon=True).start()

  def _update_state(self):
    super()._update_state()
    answer, self._answer = self._answer, None
    if isinstance(answer, str):
      self._status.set_text(answer)
    elif answer:
      self._results = answer[:MAX_RESULTS]
      for button, result in zip(self._buttons, self._results, strict=False):
        button.set_text(str(result['place_name']))
        distance = distance_to(result, self._position)
        # the street and town tell two of a kind apart
        address = ", ".join(str(result['address']).split(", ")[:2])
        button.set_value(f"{distance}, {address}" if distance and address else distance or address)


class NavigationLayoutMici(NavigationScroller):
  def __init__(self):
    super().__init__()
    self._go_callback: Callable[[], None] | None = None
    self._places = Places()
    self._shown_places: list[dict] = []
    self._trip: list[Stop] = []
    self._last_refresh = 0

    self._trip_btn = TripButton()
    self._skip_btn = BigButton("skip this stop")
    self._end_btn = BigButton("end trip")
    self._search_btn = BigButton("search", "address or place")
    self._trip_btn.set_visible(lambda: bool(self._trip))
    self._end_btn.set_visible(lambda: bool(self._trip))
    self._skip_btn.set_visible(lambda: len(self._trip) > 1)
    self._trip_btn.set_click_callback(lambda: gui_app.push_widget(StopsLayout(self._trip)))
    self._skip_btn.set_click_callback(lambda: self._change(lambda: next_stop(ui_state.params)))
    self._end_btn.set_click_callback(lambda: self._change(lambda: clear_trip(ui_state.params)))
    self._search_btn.set_click_callback(self._open_search)

    self._place_btns = [BigButton("", " ") for _ in range(MAX_RECENTS + MAX_SAVED)]
    for i, button in enumerate(self._place_btns):
      button.set_visible(lambda i=i: i < len(self._shown_places))
      button.set_click_callback(lambda i=i: self._pick(self._shown_places[i]['name'], self._shown_places[i]['stops']))

    self._scroller.add_widgets([self._trip_btn, self._search_btn, self._skip_btn, self._end_btn, *self._place_btns])
    self._when = WhenLayout(self._set_trip)
    self._results = ResultsLayout(self._pick)

  def set_go_callback(self, callback: Callable[[], None]):
    """Called with a new trip while driving, to get back to the road."""
    self._go_callback = callback

  def show_event(self):
    super().show_event()
    self._refresh(places=True)

  def _refresh(self, places: bool = False):
    self._trip = get_trip(ui_state.params)
    if self._trip:
      self._trip_btn.refresh(self._trip)
      self._skip_btn.set_value(f"on to {stop_name(self._trip[1])}" if len(self._trip) > 1 else "")
    if places:
      self._shown_places = self._places.load()[:len(self._place_btns)]
      position = car_position()
      for button, place in zip(self._place_btns, self._shown_places, strict=False):
        button.set_text(place['name'])
        stops = place['stops']
        button.set_value(f"{len(stops)} stops, to {stop_name(stops[-1])}" if len(stops) > 1 else distance_to(stops[0], position) or "go")

  def _update_state(self):
    super()._update_state()
    if gui_app.frame - self._last_refresh > gui_app.target_fps // 2:
      self._last_refresh = gui_app.frame
      self._refresh()

  def _open_search(self):
    def on_query(query: str):
      gui_app.push_widget(self._results)
      self._results.search(query)
    gui_app.push_widget(BigInputDialog("where to?", confirm_callback=on_query))

  def _pick(self, name: str, stops: list[Stop]):
    stops = [{key: stop[key] for key in ('latitude', 'longitude', 'place_name') if key in stop} for stop in stops]
    self._places.add(name, stops)
    if trip := get_trip(ui_state.params):
      self._when.set_stops(stops, trip)
      gui_app.push_widget(self._when)
    else:
      self._set_trip(stops)

  def _set_trip(self, stops: list[Stop]):
    self._change(lambda: set_trip(ui_state.params, stops), go=True)

  def _change(self, change: Callable, go: bool = False):
    change()
    ui_state.update_params()
    self._refresh(places=True)
    self._scroller.scroll_panel.set_offset(0.0)
    if go and ui_state.started and self._go_callback is not None:
      self._go_callback()
    else:
      gui_app.pop_widgets_to(self)


class StopsLayout(NavigationScroller):
  """The stops of the trip. A tap goes to one right away, without the ones before it."""

  def __init__(self, trip: list[Stop]):
    super().__init__()
    position = car_position()
    for i, stop in enumerate(trip):
      button = BigButton(stop_name(stop), f"stop {i + 1}" + (f", {distance}" if (distance := distance_to(stop, position)) else ""))
      button.set_click_callback(lambda i=i: self._go(trip[i:]))
      self._scroller.add_widget(button)

  def _go(self, stops: list[Stop]):
    set_trip(ui_state.params, stops)
    self.dismiss()
