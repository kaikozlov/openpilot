from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import numpy as np

from openpilot.common.test import OpenpilotTestCase


class TestMiciNavigation(OpenpilotTestCase):
  def test_distance(self):
    from openpilot.selfdrive.ui.mici.onroad import navigation
    for metric, meters, text in [(False, 3, '0 ft'), (False, 290, '950 ft'), (False, 1609, '1.0 mi'), (False, 15900, '9.9 mi'),
                                 (False, 16060, '10 mi'), (True, 994, '990 m'), (True, 996, '1.0 km'), (True, 9960, '10 km')]:
      with patch.object(navigation, 'ui_state', SimpleNamespace(is_metric=metric)):
        self.assertEqual(navigation.format_distance(meters), text)

  def test_short_name(self):
    from openpilot.selfdrive.ui.mici.onroad.navigation import short_name
    for name, short in [('East Kellogg Drive', 'E Kellogg Dr'), ('I 5 North', 'I-5 N'), ('Exit 8: 13th Street', 'Exit 8: 13th St'),
                        ('North Street', 'North St'), ('Avenue of the Stars', 'Avenue of the Stars'),
                        ('Park Boulevard', 'Park Blvd'), ('US 54 West', 'US 54 W'), ('', '')]:
      self.assertEqual(short_name(name), short)

  def test_maneuver(self):
    from openpilot.selfdrive.ui.mici.onroad.maneuver_icon import STRAIGHT, _alpha, get_maneuver
    for kind, modifier, maneuver in [('turn', 'right', ('turn', 1)), ('end of road', 'left', ('turn', -1)), ('turn', 'sharp left', ('sharp', -1)),
                                     ('continue', 'uturn', ('uturn', -1)), ('off ramp', 'slight right', ('exit', 1)), ('on ramp', 'straight', STRAIGHT),
                                     ('fork', 'slight left', ('keep', -1)), ('merge', 'slight left', ('merge', -1)), ('new name', 'straight', STRAIGHT),
                                     ('roundabout', 'right', ('roundabout', 1)), ('exit roundabout', 'straight', ('roundabout', 0)),
                                     ('arrive', '', ('arrive', 0)), ('', '', STRAIGHT)]:
      self.assertEqual(get_maneuver(kind, modifier), maneuver)
      self.assertTrue(_alpha(*maneuver, 42).any())

  def test_lanes(self):
    from openpilot.cereal import messaging
    from openpilot.selfdrive.ui.mici.onroad.maneuver_icon import _lane_alpha
    from openpilot.selfdrive.ui.mici.onroad.navigation import NavigationPanel, fit_lanes
    instruction = messaging.new_message('navInstruction').navInstruction
    instruction.lanes = [{'directions': ['left', 'straight']}, {'directions': ['straight', 'slightRight'], 'active': True, 'activeDirection': 'slightRight'},
                         {'directions': ['right'], 'active': True}]
    lanes = NavigationPanel._get_lanes(instruction.as_reader())
    self.assertEqual(lanes, [(('left', 'straight'), None), (('straight', 'slightRight'), 'slightRight'), (('right',), '')])
    placed, size, width = fit_lanes(tuple(lanes), 36, 150)
    self.assertEqual((len(placed), size), (3, 36))
    self.assertLessEqual(width, 150)
    for active in (0, 5, 10, 11):  # too many: the ones to be in stay
      many = tuple((('straight',), 'straight' if i == active else None) for i in range(12))
      placed, size, width = fit_lanes(many, 36, 134)
      self.assertIn('straight', [follow for _, follow, _ in placed])
      self.assertGreater(len(placed), 3)
      self.assertLessEqual(width, 134)

    for a, b in [('left', 'right'), ('slightLeft', 'slightRight')]:
      difference = abs(_lane_alpha((a,), 40).astype(int) - _lane_alpha((b,), 40)[:, ::-1])
      self.assertLess(difference.mean(), 1)
    self.assertTrue(_lane_alpha(('none',), 30).any())

  def _panel(self, navigation):
    sm = MagicMock()
    sm.valid = sm.alive = {'navInstruction': True, 'modelV2': True}
    instruction = SimpleNamespace(maneuverType='turn', maneuverModifier='right', maneuverPrimaryText='A St', maneuverDistance=5000.0, distanceRemaining=9000.0,
                                  timeRemaining=600.0, lanes=[], timeZone='America/Chicago')
    car = SimpleNamespace(vEgo=30.0)
    sm.__getitem__.side_effect = {'navInstruction': instruction, 'carState': car, 'modelV2': SimpleNamespace(navEnabled=True)}.get
    for name, value in (('ui_state', SimpleNamespace(sm=sm, is_metric=False, nav_destination={}, nav_stops_after=0)), ('latest_gps_source', lambda _: 'gps'),
                        ('system_time_valid', lambda: True)):
      patcher = patch.object(navigation, name, value)
      patcher.start()
      self.addCleanup(patcher.stop)
    with patch.object(navigation.gui_app, 'font'):
      return navigation.NavigationPanel(), instruction, car

  def test_width(self):
    from openpilot.selfdrive.ui.mici.onroad import navigation
    panel, instruction, car = self._panel(navigation)

    def width(distance: float, speed: float) -> int:
      instruction.maneuverDistance, car.vEgo = distance, speed
      for _ in range(120):
        panel._update_state()
      return panel.width

    self.assertEqual(panel.width, navigation.PANEL_WIDTH)
    self.assertEqual(width(5000, 30), navigation.SLIM_WIDTH)
    self.assertEqual(width(1500, 30), navigation.SLIM_WIDTH)
    self.assertEqual(width(1300, 30), navigation.PANEL_WIDTH)
    self.assertEqual(width(900, 15), navigation.PANEL_WIDTH)
    instruction.maneuverPrimaryText = 'B St'  # the next one is soon
    self.assertEqual(width(800, 15), navigation.PANEL_WIDTH)
    self.assertEqual(width(1100, 15), navigation.SLIM_WIDTH)
    instruction.maneuverPrimaryText, instruction.maneuverModifier = 'C St', 'straight'  # nothing to do
    self.assertEqual(width(100, 15), navigation.SLIM_WIDTH)
    with patch.object(navigation, 'latest_gps_source', lambda _: None):  # has something to say
      self.assertEqual(width(100, 15), navigation.PANEL_WIDTH)

  def test_zoom(self):
    from openpilot.selfdrive.navigation import model_map
    from openpilot.selfdrive.ui.mici.onroad import navigation
    panel, instruction, car = self._panel(navigation)
    car.vEgo = 12.0

    def zoom(distance: float, seconds: float = 3.0) -> float:
      instruction.maneuverDistance = distance
      for _ in range(round(seconds * navigation.gui_app.target_fps)):
        panel._update_state()
        value = panel._update_zoom(panel._attention.x)
      return value

    self.assertAlmostEqual(zoom(5000), navigation.FAR_ZOOM, places=2)
    zooms = [zoom(distance, 0.1) for distance in np.arange(400, 0, -1.2)]
    self.assertTrue(((0 <= np.diff(zooms)) & (np.diff(zooms) < 0.02)).all())  # only in, and slowly
    self.assertAlmostEqual(zooms[-1], navigation.NEAR_ZOOM, places=2)
    for distance in (0, 50, 100, 140):  # not under the text
      row = navigation.NEAR_TRIP_ROW - navigation.CAR_ABOVE - distance / model_map.METERS_PER_PIXEL * zoom(distance)
      self.assertGreater(row, navigation.MAP_TOP + 18)

  def test_route_used(self):
    from openpilot.selfdrive.ui.mici.onroad import navigation
    panel, _, _ = self._panel(navigation)
    now = [0.0]

    def used(seconds: float, enabled: bool) -> float:
      navigation.ui_state.sm['modelV2'].navEnabled = enabled
      with patch.object(navigation.rl, 'get_time', lambda: now[0]):
        for _ in range(round(seconds * navigation.gui_app.target_fps)):
          now[0] += 1 / navigation.gui_app.target_fps
          panel._update_state()
      return panel._route_used.x

    self.assertEqual(used(0.5, False), 0)
    self.assertGreater(used(0.5, True), 0.95)
    self.assertGreater(used(0.8, False), 0.95)  # a short gap
    self.assertGreater(used(0.1, True), 0.95)
    self.assertLess(used(1.6, False), 0.05)

  def test_route_line(self):
    from openpilot.selfdrive.ui.mici.onroad import route_line
    for points, way in [(((60, 200), (60, 100), (160, 100)), (1, 0)), (((60, 200), (60, 100), (-40, 100)), (-1, 0)), (((60, 200), (60, 20)), (0, -1)),
                        (((60, 200), (60, 100), (80, 100), (80, 20)), (0, -1)), (((60, 200), (60, 100), (62, 200)), (0, 1))]:
      line, route = route_line.smooth(np.array(points, dtype=float), 9)
      np.testing.assert_allclose(route[[0, -1]], [points[0], points[-1]], atol=1)
      turns = np.diff(np.unwrap(np.arctan2(*np.diff(line, axis=0).T)))
      self.assertTrue(abs(turns).max() < 0.5 or way == (0, 1))  # no hard corner, but where it goes back
      tip_at = route_line.along(line, 60, 135)
      tip, base = tip_at[-1], tip_at[-11]
      np.testing.assert_allclose((tip - base) / np.hypot(*(tip - base)), way, atol=0.2)
      self.assertTrue(np.isfinite(route_line.arrow(tip_at, 0.0, 0.5)).all())
    self.assertEqual([len(part) for part in route_line.smooth(np.zeros((2, 2)), 9)], [0, 0])
    for left in np.arange(0, 100, 0.7):  # all the way to the turn, and with the end of the route soon after it
      line, _ = route_line.smooth(np.array([(60, 100 + left), (60, 100), (86, 101)], dtype=float), 9)
      self.assertGreater(len(route_line.along(line, max(left - 20, 0), left + 35)), route_line.SHORTEST_ARROW)

    line = np.stack([np.arange(0, 91, 1.5), np.zeros(61)], -1)
    starts = [[dash[0][0] for dash in route_line.dashes(line, start, 5, 10)] for start in (0, 2)]
    np.testing.assert_allclose(starts[0][1:9], np.array(starts[1][1:9]) + 2)  # they come closer with the road

  def test_arrival(self):
    from openpilot.selfdrive.ui.mici.onroad import navigation
    panel, instruction, _ = self._panel(navigation)

    def arrival(hour: int, minute: int, second: int = 0) -> str:
      with patch.object(navigation, 'datetime') as clock:
        clock.now.return_value = datetime(2027, 1, 1, hour, minute, second, tzinfo=UTC)
        panel._update_state()
      return panel._arrival_text()

    self.assertEqual(arrival(1, 0), '7:10 PM')
    self.assertEqual(arrival(1, 0, 40), '7:10 PM')  # a minute later for a moment is not
    self.assertEqual(arrival(1, 1), '7:11 PM')
    self.assertEqual(arrival(6, 0), '12:10 AM')
    instruction.timeZone = 'America/Los_Angeles'
    self.assertEqual(arrival(1, 1), '5:11 PM')
    navigation.ui_state.is_metric = True
    self.assertEqual(arrival(1, 1), '17:11')
    for zone in ('', 'Not/A zone', '../etc'):
      instruction.timeZone = zone
      self.assertEqual(arrival(1, 1), '')
    instruction.timeZone = 'America/Chicago'
    with patch.object(navigation, 'system_time_valid', lambda: False):
      self.assertEqual(arrival(1, 1), '')
