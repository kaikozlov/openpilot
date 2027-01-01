import math
import numpy as np

from opendbc.car.structs import car
from openpilot.common.constants import CV
from openpilot.common.realtime import DT_CTRL


# WARNING: this value was determined based on the model's training distribution,
#          model predictions above this speed can be unpredictable
# V_CRUISE's are in kph
V_CRUISE_MIN = 8
V_CRUISE_MAX = 145
V_CRUISE_UNSET = 255
V_CRUISE_INITIAL = 40
IMPERIAL_INCREMENT = round(CV.MPH_TO_KPH, 1)  # round here to avoid rounding errors incrementing set speed

# a posted limit changes the set speed once, and a change by the driver holds until the next limit
LIMIT_MAX_CHANGE = 34  # kph, 20 mph and the rounding of a set speed. a limit further away waits for the driver
LIMIT_STEADY_TIME = 1.0  # seconds a limit has to stay, signs come and go for a moment
LIMIT_FORGET_TIME = 5.0  # seconds without a limit before the same one is a new one
LIMIT_AGREE_DISTANCE = 350.0  # m the car and the route have to differ for. on recorded drives one has a change up to 310 m before the other
LIMIT_OFFER_TIME = 10.0  # seconds the driver has to take a limit
LIMIT_REACT_TIME = 0.3  # seconds after an offer comes up that a press isn't an answer to it yet
LIMIT_DRIVER_TIME = 5.0  # seconds after the driver sets a speed near the next limit, seeing the sign first, that it holds
LIMIT_DRIVER_CHANGE = 8  # kph, 5 mph
LIMIT_STOP_SPEED = 8  # kph, 5 mph. below it the speed of the car says nothing about the road

ButtonEvent = car.CarState.ButtonEvent
ButtonType = car.CarState.ButtonEvent.Type
CRUISE_LONG_PRESS = 50
CRUISE_NEAREST_FUNC = {
  ButtonType.accelCruise: math.ceil,
  ButtonType.decelCruise: math.floor,
}
CRUISE_INTERVAL_SIGN = {
  ButtonType.accelCruise: +1,
  ButtonType.decelCruise: -1,
}


def get_speed_limit_target(speed_limit: float, offset_kph: int, is_metric: bool) -> float:
  """Set speed in kph for a limit in m/s, a whole number in the units shown"""
  if speed_limit <= 0:
    return 0.
  if is_metric:
    target = round(speed_limit * CV.MS_TO_KPH) + offset_kph
  else:
    target = (round(speed_limit * CV.MS_TO_MPH) + round(offset_kph * CV.KPH_TO_MPH)) * IMPERIAL_INCREMENT
  return float(np.clip(round(target, 1), V_CRUISE_MIN, V_CRUISE_MAX))


def is_speed_for_limit(v_cruise: float, target: float, last_target: float) -> bool:
  """Whether a speed the driver set is their speed for a limit. Below a higher limit they are still on the way up to it"""
  return abs(target - v_cruise) <= LIMIT_DRIVER_CHANGE and not v_cruise < target > last_target > 0


class SpeedLimitSource:
  """A limit once it has stayed for a moment"""
  def __init__(self):
    self.limit = 0.  # m/s, 0 without a limit
    self.target = 0.  # kph, the set speed for it
    self.latest = 0.
    self._latest_frames = 0

  def update(self, limit: float, target: float) -> None:
    self._latest_frames = self._latest_frames + 1 if target == self.latest else 1
    self.latest = target
    if self._latest_frames * DT_CTRL >= (LIMIT_STEADY_TIME if target else LIMIT_FORGET_TIME):
      self.limit, self.target = limit, target


class SpeedLimitCruise:
  """The set speed for the posted limit, from the signs the car reads and the map along the route.

  A camera reads signs of other roads, like the one on an exit, and a map can be out of date. While they differ, the limit from
  before holds, or the lower one if both are above it, and the other one is offered. With only one
  of them that one counts, as on ramps, which often have no limit on the map.
  """
  def __init__(self):
    self.reset()

  def reset(self):
    self.target = 0.  # kph, 0 without a limit
    self.disputed = 0.  # kph, the target that only one of the car and the route has
    self.offer = 0.  # kph, a target for the driver to take: one too far from the set speed, or the disputed one
    self._car = SpeedLimitSource()
    self._route = SpeedLimitSource()
    self._sources = (0., 0.)
    self._differ_distance = 0.  # m
    self._asked = 0.  # the last disputed one offered
    self.used = 0.  # the last target set or offered
    self._offer_frames = 0

  @property
  def is_new(self) -> bool:
    return self.target != self.used

  @property
  def sign(self) -> float:
    """The limit to show in m/s: the offered one, or the one in use"""
    shown = self.offer or self.target or self.disputed
    return next((s.limit for s in (self._car, self._route) if s.target == shown), self._car.limit or self._route.limit)

  def update(self, car_limit: float, route_limit: float, v_ego: float, offset_kph: int, is_metric: bool) -> None:
    for source, limit in ((self._car, car_limit), (self._route, route_limit)):
      source.update(limit, get_speed_limit_target(limit, offset_kph, is_metric))
    self._update_target(self._car.target, self._route.target, v_ego)

    self._offer_frames += 1
    if self.offer not in (self.target, self.disputed) or self._offer_frames * DT_CTRL >= LIMIT_OFFER_TIME:
      self.withdraw()

  def _update_target(self, car_target: float, route_target: float, v_ego: float) -> None:
    if (car_target, route_target) != self._sources:
      self._sources = (car_target, route_target)
      self._differ_distance = 0.

    if car_target and route_target and car_target != route_target:
      if self.disputed not in self._sources:
        self.disputed = 0.
      # both say the road got faster, so the lower one is safe to use before they agree
      if 0 < self.target < min(car_target, route_target):
        self.target = min(car_target, route_target)
        self.disputed = self._asked = max(car_target, route_target)  # not offered, the map often has it too early
      # one that is gone for a moment may come back the same as the other, or stay gone
      if self._car.latest and self._route.latest:
        self._differ_distance += v_ego * DT_CTRL
      if self._differ_distance >= LIMIT_AGREE_DISTANCE:
        if self.target not in self._sources:
          self.target = 0.
        self.disputed = car_target if car_target != self.target else route_target
    else:
      self.target = car_target or route_target
      self.disputed = self._asked = 0.

    if not self.target:
      self.used = 0.

  def use(self, speed: float | None) -> float | None:
    """The target if it is near a speed, otherwise it is offered. Without a speed to compare it to, the target"""
    self.withdraw()
    self.used = self.target
    if speed is None or abs(self.target - speed) <= LIMIT_MAX_CHANGE:
      return self.target
    self._offer(self.target)
    return None

  def ask(self, v_cruise: float) -> None:
    """Offer the disputed target, once"""
    if self.disputed != self._asked:
      self._asked = self.disputed
      if self.disputed not in (0., v_cruise):
        self._offer(self.disputed)

  def ask_again(self) -> None:
    self._asked = 0.

  def _offer(self, target: float) -> None:
    self.offer = target
    self._offer_frames = 0

  def answer(self, direction: int, v_cruise: float, held_frames: int) -> float | None:
    """The set speed after a button answers the offer: toward it takes it, away from it turns it down. None if it isn't an answer"""
    if not self.offer or (self._offer_frames - held_frames) * DT_CTRL < LIMIT_REACT_TIME:
      return None
    speed = self.offer if (self.offer - v_cruise) * direction > 0 else v_cruise
    self.withdraw()
    return speed

  def driver_set(self, v_cruise: float) -> None:
    """A driver who sets the speed for the disputed limit goes by that one"""
    if v_cruise == self.offer:
      self.withdraw()
    closer = not self.target or abs(self.disputed - v_cruise) < abs(self.target - v_cruise)
    if self.disputed and closer and is_speed_for_limit(v_cruise, self.disputed, self.target):
      self.target = self.used = self.disputed
      self.disputed = self._asked = next(target for target in self._sources if target != self.target)

  def withdraw(self) -> None:
    self.offer = 0.


class VCruiseHelper:
  def __init__(self, CP):
    self.CP = CP
    self.v_cruise_kph = V_CRUISE_UNSET
    self.v_cruise_cluster_kph = V_CRUISE_UNSET
    self.v_cruise_kph_last = 0
    self.button_timers = {ButtonType.decelCruise: 0, ButtonType.accelCruise: 0}
    self.button_change_states = {btn: {"standstill": False, "enabled": False} for btn in self.button_timers}
    self.speed_limit = SpeedLimitCruise()
    self.answered_speed_limit = False  # with the button held now
    self.default_v_cruise_kph = 0.  # set when engaging from a stop without a limit, for the first limit to replace
    self.enabled_last = False
    self.frames_since_button = math.inf

  @property
  def v_cruise_initialized(self):
    return self.v_cruise_kph != V_CRUISE_UNSET

  def update_speed_limit(self, car_limit: float, route_limit: float, v_ego: float, offset_kph: int | None, is_metric: bool) -> float:
    """The limit to show, from the car's and the route's. All in m/s, 0 without one. offset_kph is None to not drive by the limit"""
    if offset_kph is None:
      self.speed_limit.reset()
      return car_limit or route_limit
    self.speed_limit.update(car_limit, route_limit, v_ego, offset_kph, is_metric)
    return self.speed_limit.sign

  def update_v_cruise(self, CS, enabled, is_metric):
    self.v_cruise_kph_last = self.v_cruise_kph

    if CS.cruiseState.available:
      if not self.CP.pcmCruise:
        # if stock cruise is completely disabled, then we can use our own set speed logic
        self._update_v_cruise_non_pcm(CS, enabled, is_metric)
        if self.v_cruise_kph != self.v_cruise_kph_last:
          self.speed_limit.driver_set(self.v_cruise_kph)
        self._update_v_cruise_speed_limit(CS, enabled)
        self.v_cruise_cluster_kph = self.v_cruise_kph
        self.update_button_timers(CS, enabled)
      else:
        self.v_cruise_kph = CS.cruiseState.speed * CV.MS_TO_KPH
        self.v_cruise_cluster_kph = CS.cruiseState.speedCluster * CV.MS_TO_KPH
        if CS.cruiseState.speed == 0:
          self.v_cruise_kph = V_CRUISE_UNSET
          self.v_cruise_cluster_kph = V_CRUISE_UNSET
        elif CS.cruiseState.speed == -1:
          self.v_cruise_kph = -1
          self.v_cruise_cluster_kph = -1
    else:
      self.v_cruise_kph = V_CRUISE_UNSET
      self.v_cruise_cluster_kph = V_CRUISE_UNSET

  def _update_v_cruise_speed_limit(self, CS, enabled):
    if not enabled:
      self.speed_limit.withdraw()
      self.speed_limit.ask_again()
      self.default_v_cruise_kph = 0.
    elif not self.enabled_last:  # initialize_v_cruise uses it when enabling
      pass
    elif self.speed_limit.is_new:
      limit_target = self.speed_limit.target
      by_driver = self.frames_since_button * DT_CTRL < LIMIT_DRIVER_TIME and is_speed_for_limit(self.v_cruise_kph, limit_target, self.speed_limit.used)
      speed = self.v_cruise_kph if self.v_cruise_kph != self.default_v_cruise_kph else None
      if speed is not None and CS.gasPressed and limit_target > speed:  # the driver speeds up for it already
        speed = max(speed, min(CS.vEgo * CV.MS_TO_KPH, limit_target))
      target = self.speed_limit.use(speed)
      if target is not None and not by_driver:
        self.v_cruise_kph = target
      self.default_v_cruise_kph = 0.
    else:
      self.speed_limit.ask(self.v_cruise_kph)
    self.enabled_last = enabled

  def _update_v_cruise_non_pcm(self, CS, enabled, is_metric):
    # handle button presses. TODO: this should be in state_control, but a decelCruise press
    # would have the effect of both enabling and changing speed is checked after the state transition
    if not enabled:
      return

    long_press = False
    button_type = None

    v_cruise_delta = 1. if is_metric else IMPERIAL_INCREMENT

    for b in CS.buttonEvents:
      if b.type.raw in self.button_timers and not b.pressed:
        if self.button_timers[b.type.raw] > CRUISE_LONG_PRESS:
          return  # end long press
        button_type = b.type.raw
        break
    else:
      for k, timer in self.button_timers.items():
        if timer and timer % CRUISE_LONG_PRESS == 0:
          button_type = k
          long_press = True
          break

    if button_type is None:
      return

    # Don't adjust speed when pressing resume to exit standstill
    cruise_standstill = self.button_change_states[button_type]["standstill"] or CS.cruiseState.standstill
    if button_type == ButtonType.accelCruise and cruise_standstill:
      return

    # Don't adjust speed if we've enabled since the button was depressed (some ports enable on rising edge)
    if not self.button_change_states[button_type]["enabled"]:
      return

    if self.answered_speed_limit:
      return
    answer = self.speed_limit.answer(CRUISE_INTERVAL_SIGN[button_type], self.v_cruise_kph, self.button_timers[button_type])
    if answer is not None:
      self.v_cruise_kph = answer
      self.answered_speed_limit = True
      return

    v_cruise_delta = v_cruise_delta * (5 if long_press else 1)
    if long_press and self.v_cruise_kph % v_cruise_delta != 0:  # partial interval
      self.v_cruise_kph = CRUISE_NEAREST_FUNC[button_type](self.v_cruise_kph / v_cruise_delta) * v_cruise_delta
    else:
      self.v_cruise_kph += v_cruise_delta * CRUISE_INTERVAL_SIGN[button_type]

    # If set is pressed while overriding, clip cruise speed to minimum of vEgo
    if CS.gasPressed and button_type in (ButtonType.decelCruise, ButtonType.setCruise):
      self.v_cruise_kph = max(self.v_cruise_kph, CS.vEgo * CV.MS_TO_KPH)

    self.v_cruise_kph = np.clip(round(self.v_cruise_kph, 1), V_CRUISE_MIN, V_CRUISE_MAX)

  def update_button_timers(self, CS, enabled):
    self.frames_since_button = 0 if any(b.type.raw in self.button_timers for b in CS.buttonEvents) else self.frames_since_button + 1

    # increment timer for buttons still pressed
    for k in self.button_timers:
      if self.button_timers[k] > 0:
        self.button_timers[k] += 1

    for b in CS.buttonEvents:
      if b.type.raw in self.button_timers:
        # Start/end timer and store current state on change of button pressed
        self.button_timers[b.type.raw] = 1 if b.pressed else 0
        self.answered_speed_limit = False
        self.button_change_states[b.type.raw] = {"standstill": CS.cruiseState.standstill, "enabled": enabled}

  def initialize_v_cruise(self, CS, initial_speed: int) -> None:
    # initializing is handled by the PCM
    if self.CP.pcmCruise:
      return

    v_ego_kph = CS.vEgo * CV.MS_TO_KPH
    resume = any(b.type in (ButtonType.accelCruise, ButtonType.resumeCruise) for b in CS.buttonEvents) and self.v_cruise_initialized
    if resume and not (self.speed_limit.target and self.speed_limit.is_new):
      self.v_cruise_kph = self.v_cruise_kph_last
    elif self.speed_limit.target:
      # not slower than the car drives, and no further up than a limit goes by itself, except from a stop
      v_cruise_kph = self.speed_limit.use(v_ego_kph if v_ego_kph > LIMIT_STOP_SPEED else None) or min(initial_speed, self.speed_limit.target)
      self.v_cruise_kph = float(np.clip(max(v_cruise_kph, round(v_ego_kph)), V_CRUISE_MIN, V_CRUISE_MAX))
    else:
      self.v_cruise_kph = int(round(np.clip(max(v_ego_kph, initial_speed), V_CRUISE_INITIAL, V_CRUISE_MAX)))
      if v_ego_kph <= LIMIT_STOP_SPEED:
        self.default_v_cruise_kph = self.v_cruise_kph

    self.v_cruise_cluster_kph = self.v_cruise_kph
