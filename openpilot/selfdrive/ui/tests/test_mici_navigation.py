from types import SimpleNamespace
from unittest.mock import patch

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
