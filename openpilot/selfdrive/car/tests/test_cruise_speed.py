import itertools
import numpy as np

from openpilot.common.test import OpenpilotTestCase
from openpilot.common.parameterized import parameterized_class
from openpilot.cereal import log
from openpilot.selfdrive.car.cruise import (
  CRUISE_LONG_PRESS, IMPERIAL_INCREMENT, LIMIT_AGREE_DISTANCE, LIMIT_DRIVER_TIME, LIMIT_FORGET_TIME, LIMIT_OFFER_TIME, V_CRUISE_INITIAL,
  V_CRUISE_MAX, V_CRUISE_MIN, VCruiseHelper, get_speed_limit_target,
)
from opendbc.car.structs import car
from openpilot.common.constants import CV
from openpilot.common.realtime import DT_CTRL
from openpilot.selfdrive.test.longitudinal_maneuvers.maneuver import Maneuver

ButtonEvent = car.CarState.ButtonEvent
ButtonType = car.CarState.ButtonEvent.Type


def run_cruise_simulation(cruise, personality, t_end=20.):
  man = Maneuver(
    '',
    duration=t_end,
    initial_speed=max(cruise - 1., 0.0),
    lead_relevancy=True,
    initial_distance_lead=100,
    cruise_values=[cruise],
    prob_lead_values=[0.0],
    breakpoints=[0.],
    personality=personality,
  )
  valid, output = man.evaluate()
  assert valid
  return output[-1, 3]


@parameterized_class(("personality", "speed"), itertools.product(
                      log.LongitudinalPersonality.schema.enumerants, # personality
                      [5,35])) # speed
class TestCruiseSpeed(OpenpilotTestCase):
  personality: str
  speed: int

  def test_cruise_speed(self):
    print(f'Testing {self.speed} m/s')
    cruise_speed = float(self.speed)

    simulation_steady_state = run_cruise_simulation(cruise_speed, self.personality)
    self.assertAlmostEqual(simulation_steady_state, cruise_speed, delta=.01, msg=f'Did not reach {self.speed} m/s')


# TODO: test pcmCruise
@parameterized_class(('pcm_cruise',), [(False,)])
class TestVCruiseHelper(OpenpilotTestCase):
  pcm_cruise: bool

  def setup_method(self):
    self.CP = car.CarParams(pcmCruise=self.pcm_cruise)
    self.v_cruise_helper = VCruiseHelper(self.CP)
    self.reset_cruise_speed_state()

  def reset_cruise_speed_state(self):
    # Two resets previous cruise speed
    for _ in range(2):
      self.v_cruise_helper.update_v_cruise(car.CarState(cruiseState={"available": False}), enabled=False, is_metric=False)

  def enable(self, v_ego):
    # Simulates user pressing set with a current speed
    self.v_cruise_helper.initialize_v_cruise(car.CarState(vEgo=v_ego), V_CRUISE_INITIAL)

  def test_adjust_speed(self):
    """
    Asserts speed changes on falling edges of buttons.
    """

    self.enable(V_CRUISE_INITIAL * CV.KPH_TO_MS)

    for btn in (ButtonType.accelCruise, ButtonType.decelCruise):
      for pressed in (True, False):
        CS = car.CarState(cruiseState={"available": True})
        CS.buttonEvents = [ButtonEvent(type=btn, pressed=pressed)]

        self.v_cruise_helper.update_v_cruise(CS, enabled=True, is_metric=False)
        assert pressed == (self.v_cruise_helper.v_cruise_kph == self.v_cruise_helper.v_cruise_kph_last)

  def test_rising_edge_enable(self):
    """
    Some car interfaces may enable on rising edge of a button,
    ensure we don't adjust speed if enabled changes mid-press.
    """

    # NOTE: enabled is always one frame behind the result from button press in controlsd
    for enabled, pressed in ((False, False),
                             (False, True),
                             (True, False)):
      CS = car.CarState(cruiseState={"available": True})
      CS.buttonEvents = [ButtonEvent(type=ButtonType.decelCruise, pressed=pressed)]
      self.v_cruise_helper.update_v_cruise(CS, enabled=enabled, is_metric=False)
      if pressed:
        self.enable(V_CRUISE_INITIAL * CV.KPH_TO_MS)

      # Expected diff on enabling. Speed should not change on falling edge of pressed
      assert (not pressed) == (self.v_cruise_helper.v_cruise_kph == self.v_cruise_helper.v_cruise_kph_last)

  def test_resume_in_standstill(self):
    """
    Asserts we don't increment set speed if user presses resume/accel to exit cruise standstill.
    """

    self.enable(0)

    for standstill in (True, False):
      for pressed in (True, False):
        CS = car.CarState(cruiseState={"available": True, "standstill": standstill})
        CS.buttonEvents = [ButtonEvent(type=ButtonType.accelCruise, pressed=pressed)]
        self.v_cruise_helper.update_v_cruise(CS, enabled=True, is_metric=False)

        # speed should only update if not at standstill and button falling edge
        should_equal = standstill or pressed
        assert should_equal == (self.v_cruise_helper.v_cruise_kph == self.v_cruise_helper.v_cruise_kph_last)

  def test_set_gas_pressed(self):
    """
    Asserts pressing set while enabled with gas pressed sets
    the speed to the maximum of vEgo and current cruise speed.
    """

    for v_ego in np.linspace(0, 100, 101):
      self.reset_cruise_speed_state()
      self.enable(V_CRUISE_INITIAL * CV.KPH_TO_MS)

      # first decrement speed, then perform gas pressed logic
      expected_v_cruise_kph = self.v_cruise_helper.v_cruise_kph - IMPERIAL_INCREMENT
      expected_v_cruise_kph = max(expected_v_cruise_kph, v_ego * CV.MS_TO_KPH)  # clip to min of vEgo
      expected_v_cruise_kph = float(np.clip(round(expected_v_cruise_kph, 1), V_CRUISE_MIN, V_CRUISE_MAX))

      CS = car.CarState(vEgo=float(v_ego), gasPressed=True, cruiseState={"available": True})
      CS.buttonEvents = [ButtonEvent(type=ButtonType.decelCruise, pressed=False)]
      self.v_cruise_helper.update_v_cruise(CS, enabled=True, is_metric=False)

      # TODO: fix skipping first run due to enabled on rising edge exception
      if v_ego == 0.0:
        continue
      assert expected_v_cruise_kph == self.v_cruise_helper.v_cruise_kph

  def test_initialize_v_cruise(self):
    """
    Asserts allowed cruise speeds on enabling with SET.
    """

    for v_ego in np.linspace(0, 100, 101):
      self.reset_cruise_speed_state()
      assert not self.v_cruise_helper.v_cruise_initialized

      self.enable(float(v_ego))
      assert V_CRUISE_INITIAL <= self.v_cruise_helper.v_cruise_kph <= V_CRUISE_MAX
      assert self.v_cruise_helper.v_cruise_initialized


class TestSpeedLimit(OpenpilotTestCase):
  """Speeds here are in mph"""
  def setup_method(self):
    self.helper = VCruiseHelper(car.CarParams(pcmCruise=False))
    self.enabled = False
    self.offset = 0
    self.v_ego = 0
    self.drive(1)

  def drive(self, seconds, limit=0, v_ego=None, button=None, pressed=False, route=0, gas=False):
    self.v_ego = self.v_ego if v_ego is None else v_ego
    for i in range(round(seconds / DT_CTRL)):
      CS = car.CarState(cruiseState={"available": True}, vEgo=self.v_ego * CV.MPH_TO_MS, gasPressed=gas)
      if button is not None and i == 0:
        CS.buttonEvents = [ButtonEvent(type=button, pressed=pressed)]
      offset_kph = None if self.offset is None else round(self.offset * CV.MPH_TO_KPH)
      # navd's message has less precision
      self.sign = self.helper.update_speed_limit(limit * CV.MPH_TO_MS, float(np.float32(route * CV.MPH_TO_MS)),
                                                 self.v_ego * CV.MPH_TO_MS, offset_kph, is_metric=False) * CV.MS_TO_MPH
      self.helper.update_v_cruise(CS, enabled=self.enabled, is_metric=False)

  def engage(self, limit=0, v_ego=0, button=ButtonType.decelCruise):
    self.enabled = True
    self.drive(DT_CTRL, limit, v_ego)
    self.helper.initialize_v_cruise(car.CarState(vEgo=v_ego * CV.MPH_TO_MS, buttonEvents=[ButtonEvent(type=button, pressed=False)]), V_CRUISE_INITIAL)

  def disengage(self, limit=0, seconds=10.):
    self.enabled = False
    self.drive(seconds, limit)

  def press(self, button, limit, seconds=0.1, route=0):
    self.drive(seconds, limit, button=button, pressed=True, route=route)
    self.drive(DT_CTRL, limit, button=button, route=route)

  @property
  def set_speed(self):
    return round(self.helper.v_cruise_kph * CV.KPH_TO_MPH)

  @property
  def agree_time(self):
    return LIMIT_AGREE_DISTANCE / (self.v_ego * CV.MPH_TO_MS)

  @property
  def offer(self):
    return round(self.helper.speed_limit.offer * CV.KPH_TO_MPH)

  def test_target(self):
    for mph in range(5, 85, 5):
      assert round(get_speed_limit_target(mph * CV.MPH_TO_MS, 0, False) * CV.KPH_TO_MPH) == mph
      assert round(get_speed_limit_target(mph * CV.MPH_TO_MS, 8, False) * CV.KPH_TO_MPH) == mph + 5
    for kph in range(10, 145, 10):
      assert get_speed_limit_target(kph * CV.KPH_TO_MS, 5, True) == kph + 5
    assert get_speed_limit_target(0, 8, False) == 0

  def test_follows_limits(self):
    self.drive(10, 70)
    self.engage(70, v_ego=62)
    assert self.set_speed == 70
    for limit in (55, 65, 45, 65, 70):
      self.drive(0.5, limit)
      assert self.set_speed != limit  # it has to stay a moment
      self.drive(1, limit)
      assert self.set_speed == limit
      self.drive(30, 0)  # no sign
      assert self.set_speed == limit
      assert self.offer == 0

  def test_offset(self):
    self.offset = 5
    self.drive(10, 70)
    self.engage(70, v_ego=70)
    assert self.set_speed == 75
    self.drive(2, 55)
    assert self.set_speed == 60

  def test_driver_change_holds_until_next_limit(self):
    self.drive(10, 70)
    self.engage(70, v_ego=70)
    self.press(ButtonType.accelCruise, 70)
    self.press(ButtonType.accelCruise, 70)
    assert self.set_speed == 72
    self.drive(60, 70)
    self.drive(LIMIT_FORGET_TIME - 1, 0)  # a gap is not a new limit
    self.drive(60, 70)
    assert self.set_speed == 72
    self.drive(2, 65)
    assert self.set_speed == 65

    # the driver sees the sign first
    self.press(ButtonType.accelCruise, 65, seconds=0.8)
    self.press(ButtonType.accelCruise, 65)
    self.press(ButtonType.accelCruise, 65)
    assert self.set_speed == 72
    self.drive(2, 70)
    assert self.set_speed == 72
    self.drive(60, 70)
    assert self.set_speed == 72

    # any other press isn't about the sign
    self.press(ButtonType.accelCruise, 70)
    self.drive(2, 55)
    assert self.set_speed == 55
    self.press(ButtonType.accelCruise, 55)
    self.drive(LIMIT_DRIVER_TIME, 55)
    self.drive(2, 60)
    assert self.set_speed == 60

  def test_engage(self):
    for limit, v_ego, set_speed, offer in ((70, 60, 70, 0), (70, 76, 76, 0), (35, 30, 35, 0), (20, 10, 20, 0),
                                           (70, 30, 30, 70), (70, 0, 70, 0), (70, 4, 70, 0), (15, 0, 15, 0), (25, 60, 60, 25),
                                           (0, 50, 50, 0), (0, 0, 25, 0)):
      with self.subTest(limit=limit, v_ego=v_ego):
        self.disengage(0)
        self.drive(10, limit)
        self.engage(limit, v_ego)
        self.drive(2, limit, v_ego)
        assert (self.set_speed, self.offer) == (set_speed, offer)

  def test_first_limit_after_a_stop(self):
    for limit in (15, 30, 45, 70):
      self.disengage(0)
      self.engage(0, v_ego=0)
      self.drive(20, 0, v_ego=20)
      assert self.set_speed == 25
      self.drive(2, limit, v_ego=25)
      assert (self.set_speed, self.offer) == (limit, 0)
    self.drive(3, 25, v_ego=70)  # only the first
    assert (self.set_speed, self.offer) == (70, 25)

    for v_ego, button, set_speed in ((0, ButtonType.accelCruise, 26), (28, None, 28)):  # a speed the driver picked
      self.disengage(0)
      self.engage(0, v_ego=v_ego)
      if button is not None:
        self.press(button, 0)
      self.drive(3, 70, v_ego=25)
      assert (self.set_speed, self.offer) == (set_speed, 70)

    self.disengage(0)
    self.engage(0, v_ego=0, button=ButtonType.accelCruise)  # resume, the speed from before
    assert self.set_speed == 28
    self.drive(3, 70, v_ego=25)
    assert (self.set_speed, self.offer) == (28, 70)

  def test_resume(self):
    self.drive(10, 70)
    self.engage(70, v_ego=70)
    self.press(ButtonType.accelCruise, 70)
    self.disengage(70)
    self.engage(70, v_ego=65, button=ButtonType.accelCruise)
    assert self.set_speed == 71
    self.disengage(45)  # not the speed of the road before
    self.engage(45, v_ego=40, button=ButtonType.accelCruise)
    assert self.set_speed == 45

  def test_far_limit_waits_for_the_driver(self):
    down, up = ButtonType.decelCruise, ButtonType.accelCruise
    hold = CRUISE_LONG_PRESS * DT_CTRL + 0.1
    self.drive(10, 70)
    self.engage(70, v_ego=70)
    self.drive(3, 25)
    assert (self.set_speed, self.offer) == (70, 25)
    self.press(down, 25, seconds=3 * hold)  # once, for as long as it is held
    assert (self.set_speed, self.offer) == (25, 0)
    self.press(up, 25, seconds=hold)
    assert self.set_speed == 30

    self.drive(3, 65)
    assert (self.set_speed, self.offer) == (30, 65)
    self.drive(LIMIT_OFFER_TIME, 65)
    assert (self.set_speed, self.offer) == (30, 0)
    self.press(up, 65, seconds=hold)
    assert self.set_speed == 35

    self.drive(1.5, 70, button=up, pressed=True)  # held since before the offer
    self.drive(DT_CTRL, 70, button=up)
    assert self.set_speed < 50

  def start_on_highway(self, limit=60, route=60):
    self.disengage(0)
    self.drive(10, limit, route=route)
    self.engage(limit, v_ego=limit)
    self.drive(2, limit, route=route)
    assert (self.set_speed, self.offer) == (limit, 0)

  def test_sign_of_another_road(self):
    down, up = ButtonType.decelCruise, ButtonType.accelCruise
    hold = CRUISE_LONG_PRESS * DT_CTRL + 0.1
    for limit, route in ((40, 60), (60, 45), (70, 60)):  # read by the car, or only on the map
      with self.subTest(limit=limit, route=route):
        other = limit if limit != 60 else route
        self.start_on_highway()
        self.drive(self.agree_time, limit, route=route)
        assert (self.set_speed, self.offer, round(self.sign)) == (60, 0, 60)
        self.drive(1.5, limit, route=route)
        assert (self.set_speed, self.offer, round(self.sign)) == (60, other, other)
        self.drive(LIMIT_OFFER_TIME, limit, route=route)
        assert (self.set_speed, self.offer, round(self.sign)) == (60, 0, 60)
        self.drive(60, limit, route=route)  # asks once
        assert (self.set_speed, self.offer) == (60, 0)

        # the speed the driver picked is still there after the sign
        for _ in range(3):
          self.press(up, limit, route=route)
        self.drive(30, 60, route=60)
        assert (self.set_speed, self.offer) == (63, 0)
        self.drive(2, 55, route=55)
        assert self.set_speed == 55

        # taking it
        self.start_on_highway()
        self.drive(self.agree_time + 1.5, limit, route=route)
        self.press(down if other < 60 else up, limit, seconds=hold, route=route)
        assert (self.set_speed, self.offer, round(self.sign)) == (other, 0, other)
        self.drive(60, limit, route=route)  # and not asked about the one before
        assert (self.set_speed, self.offer) == (other, 0)
        self.drive(2, 60, route=60)
        assert self.set_speed == 60

  def test_map_ahead_of_higher_signs(self):
    self.start_on_highway(35, 35)
    self.drive(3, 35, v_ego=40, route=65)
    assert (self.set_speed, self.offer) == (35, 0)  # the car still says 35
    for limit in (45, 55):
      self.drive(0.5, limit, route=65)
      assert self.set_speed < limit  # it has to stay a moment
      self.drive(1, limit, route=65)
      assert (self.set_speed, self.offer, round(self.sign)) == (limit, 0, limit)
      self.drive(self.agree_time + 1.5, limit, route=65)
      assert (self.set_speed, self.offer) == (limit, 0)  # and the 65 isn't offered
    self.drive(3, 40, route=65)  # a lower one still waits
    assert self.set_speed == 55

    self.start_on_highway(35, 35)
    self.drive(3, 65, v_ego=40, route=45)  # the other way around
    assert (self.set_speed, self.offer) == (45, 0)

  def test_speeding_up_for_a_higher_limit(self):
    up = ButtonType.accelCruise
    hold = CRUISE_LONG_PRESS * DT_CTRL + 0.1
    for route in (0, 35):  # the map may be later than the sign
      for gas in (False, True):
        with self.subTest(route=route, gas=gas):
          self.start_on_highway(35, 35)
          self.drive(10, 35, route=route)
          self.press(up, 35, seconds=hold, route=route)
          self.drive(0.3, 50, v_ego=43, route=route, gas=gas)
          self.press(up, 50, seconds=hold, route=route)
          assert self.set_speed == 45  # on the way, not a speed for the 50
          self.drive(3, 50, route=50 if route else 0, gas=gas)
          assert (self.set_speed, self.offer) == (50, 0)

    self.start_on_highway(35, 35)
    self.drive(3, 60, v_ego=45, route=60)  # far from the set speed
    assert (self.set_speed, self.offer) == (35, 60)
    self.start_on_highway(35, 35)
    self.drive(3, 60, v_ego=45, route=60, gas=True)  # not from the speed the driver is already at
    assert (self.set_speed, self.offer) == (60, 0)
    self.drive(3, 35, v_ego=60, route=35, gas=True)
    assert (self.set_speed, self.offer) == (60, 35)

  def test_answer_an_offer(self):
    down, up = ButtonType.decelCruise, ButtonType.accelCruise
    hold = CRUISE_LONG_PRESS * DT_CTRL + 0.1
    for limit, toward, away in ((40, down, up), (70, up, down)):
      for seconds in (0.1, hold, 3 * hold):
        with self.subTest(limit=limit, seconds=seconds):
          self.start_on_highway()
          self.drive(self.agree_time + 1.5, limit, route=60)
          assert self.offer == limit
          self.press(toward, limit, seconds=seconds, route=60)
          assert (self.set_speed, self.offer) == (limit, 0)

          self.start_on_highway()
          self.drive(self.agree_time + 1.5, limit, route=60)
          self.press(away, limit, seconds=seconds, route=60)
          self.drive(DT_CTRL, limit, route=60)
          assert (self.set_speed, self.offer, round(self.sign)) == (60, 0, 60)
          self.press(toward, limit, route=60)  # the buttons are back to normal
          assert self.set_speed == (59 if toward == down else 61)
          self.press(toward, limit, seconds=hold, route=60)
          assert self.set_speed == (55 if toward == down else 65)
          self.drive(60, limit, route=60)  # and it doesn't ask again
          assert self.offer == 0

  def test_press_as_an_offer_comes_up(self):
    for before in (0.05, -0.1):  # seconds the press starts before the offer
      self.start_on_highway()
      self.drive(self.agree_time - 2, 40, route=60)
      while not self.offer and self.helper.speed_limit._differ_distance < LIMIT_AGREE_DISTANCE - before * 60 * CV.MPH_TO_MS:
        self.drive(DT_CTRL, 40, route=60)
      self.drive(max(0., -before), 40, route=60)
      self.press(ButtonType.decelCruise, 40, route=60)
      assert (self.set_speed, self.offer) == (59, 40)

  def test_driver_goes_by_the_disputed_limit(self):
    self.start_on_highway()
    self.drive(self.agree_time + 20, 50, route=60)
    for _ in range(9):
      self.press(ButtonType.decelCruise, 50, route=60)
    self.drive(1, 50, route=60)
    assert (self.set_speed, self.offer, round(self.sign)) == (51, 0, 50)
    self.drive(2, 60, route=60)  # the end of it
    assert self.set_speed == 60

  def test_one_sees_a_change_first(self):
    for first in ((45, 60), (60, 45)):
      with self.subTest(first=first):
        self.start_on_highway()
        self.drive(self.agree_time - 1, first[0], route=first[1])
        assert (self.set_speed, self.offer) == (60, 0)
        self.drive(1.5, 45, route=45)
        assert (self.set_speed, self.offer) == (45, 0)

        self.start_on_highway()  # a lot earlier
        self.drive(self.agree_time + 1.5, first[0], route=first[1])
        assert (self.set_speed, self.offer) == (60, 45)
        self.drive(1.5, 45, route=45)
        assert (self.set_speed, self.offer) == (45, 0)

  def test_turn_onto_another_road(self):
    self.start_on_highway(45, 45)
    self.drive(20, 45, v_ego=8, route=40)  # the first sign is down the road
    assert (self.set_speed, self.offer) == (45, 0)
    self.drive(2, 40, route=40)
    assert (self.set_speed, self.offer) == (40, 0)

  def test_map_is_wrong_for_a_moment(self):
    self.start_on_highway()
    self.drive(30, 40, route=60)
    self.drive(3, 40, route=45)
    assert (self.set_speed, self.offer) == (60, 0)  # asked before
    self.drive(30, 40, route=60)
    assert (self.set_speed, self.offer, round(self.sign)) == (60, 0, 60)

  def test_both_change_and_differ(self):
    self.start_on_highway()
    self.drive(self.agree_time + 1.5, 40, route=45)
    assert (self.set_speed, self.offer, round(self.sign)) == (60, 40, 40)
    self.press(ButtonType.decelCruise, 40, seconds=CRUISE_LONG_PRESS * DT_CTRL + 0.1, route=45)
    self.drive(60, 40, route=45)
    assert (self.set_speed, self.offer) == (40, 0)
    self.drive(1.5, 45, route=45)
    assert self.set_speed == 45

  def test_limit_gone_from_the_map(self):
    self.start_on_highway()
    self.drive(self.agree_time + 20, 40, route=60)
    self.drive(LIMIT_FORGET_TIME - 1, 40)  # for a moment
    assert (self.set_speed, self.offer, round(self.sign)) == (60, 0, 60)
    self.drive(20, 40, route=60)
    assert (self.set_speed, self.offer) == (60, 0)
    self.drive(LIMIT_FORGET_TIME + 1, 40)  # on the ramp
    assert (self.set_speed, self.offer, round(self.sign)) == (40, 0, 40)

    self.start_on_highway()
    self.drive(3, 40, route=60)  # the sign just before the ramp
    self.drive(LIMIT_FORGET_TIME + 1, 40)
    assert (self.set_speed, self.offer) == (40, 0)
    self.drive(3, 35)
    assert self.set_speed == 35

  def test_only_on_the_map(self):
    self.disengage(0)
    self.drive(10, 0, route=60)
    self.engage(0, v_ego=60)
    self.drive(2, 0, route=60)
    self.drive(2, 0, route=45)
    assert (self.set_speed, self.offer, round(self.sign)) == (45, 0, 45)

  def test_engage_while_they_differ(self):
    self.disengage(0)
    self.drive(10, 60, v_ego=55, route=60)
    self.drive(20, 40, route=60)
    self.engage(40, v_ego=55)  # the limit from before
    assert self.set_speed == 60
    self.drive(1, 40, route=60)
    assert (self.set_speed, self.offer) == (60, 40)

    self.disengage(0)
    self.drive(20, 40, v_ego=50, route=60)  # never the same
    self.engage(40, v_ego=50)
    self.drive(1, 40, route=60)
    assert (self.set_speed, self.offer) == (50, 40)
    self.drive(2, 60, route=60)
    assert (self.set_speed, self.offer) == (60, 0)

  def test_off(self):
    self.offset = None
    self.drive(10, 70)
    self.engage(70, v_ego=50)
    self.drive(10, 55)
    assert (self.set_speed, self.offer) == (50, 0)
    self.offset = 0  # turned on while driving
    self.drive(2, 55)
    assert self.set_speed == 55
    self.drive(2, 25)
    self.offset = None
    self.drive(1, 25)
    assert self.offer == 0
