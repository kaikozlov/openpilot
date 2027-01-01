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
LIMIT_OFFER_TIME = 10.0  # seconds the driver has to take a limit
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


class SpeedLimitCruise:
  """The set speed for the posted limit"""
  def __init__(self):
    self.reset()

  def reset(self):
    self.target = 0.  # kph, 0 without a limit
    self.offer = 0.  # kph, a target too far from the set speed, for the driver to take
    self._used = 0.  # the last target set or offered
    self._latest = 0.
    self._latest_frames = 0
    self._offer_frames = 0

  @property
  def is_new(self) -> bool:
    return self.target != self._used

  def update(self, target: float) -> None:
    self._latest_frames = self._latest_frames + 1 if target == self._latest else 1
    self._latest = target
    if self._latest_frames * DT_CTRL >= (LIMIT_STEADY_TIME if target else LIMIT_FORGET_TIME):
      self.target = target
    if not self.target:
      self.withdraw()
      self._used = 0.

    self._offer_frames += 1
    if self._offer_frames * DT_CTRL >= LIMIT_OFFER_TIME:
      self.withdraw()

  def use(self, speed: float | None) -> float | None:
    """The target if it is near a speed, otherwise it is offered. Without a speed to compare it to, the target"""
    self.withdraw()
    self._used = self.target
    if speed is None or abs(self.target - speed) <= LIMIT_MAX_CHANGE:
      return self.target
    self.offer = self.target
    self._offer_frames = 0
    return None

  def take(self, direction: int, v_cruise: float, held_frames: int) -> bool:
    """Whether a button held toward the offer, and pressed after it came up, takes it"""
    return bool(self.offer) and (self.offer - v_cruise) * direction > 0 and held_frames <= self._offer_frames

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
    self.took_speed_limit = False  # with the button held now
    self.default_v_cruise_kph = 0.  # set when engaging from a stop without a limit, for the first limit to replace
    self.enabled_last = False
    self.frames_since_button = math.inf

  @property
  def v_cruise_initialized(self):
    return self.v_cruise_kph != V_CRUISE_UNSET

  def update_speed_limit(self, target: float | None) -> None:
    """target from get_speed_limit_target, None to not use limits"""
    if target is None:
      self.speed_limit.reset()
    else:
      self.speed_limit.update(target)

  def update_v_cruise(self, CS, enabled, is_metric):
    self.v_cruise_kph_last = self.v_cruise_kph

    if CS.cruiseState.available:
      if not self.CP.pcmCruise:
        # if stock cruise is completely disabled, then we can use our own set speed logic
        self._update_v_cruise_non_pcm(CS, enabled, is_metric)
        self._update_v_cruise_speed_limit(enabled)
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

  def _update_v_cruise_speed_limit(self, enabled):
    if not enabled:
      self.speed_limit.withdraw()
      self.default_v_cruise_kph = 0.
    elif self.enabled_last and self.speed_limit.is_new:  # initialize_v_cruise uses it when enabling
      target = self.speed_limit.use(self.v_cruise_kph if self.v_cruise_kph != self.default_v_cruise_kph else None)
      by_driver = self.frames_since_button * DT_CTRL < LIMIT_DRIVER_TIME and abs(self.speed_limit.target - self.v_cruise_kph) <= LIMIT_DRIVER_CHANGE
      if target is not None and not by_driver:
        self.v_cruise_kph = target
      self.default_v_cruise_kph = 0.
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

    if long_press:
      if self.took_speed_limit:
        return
      if self.speed_limit.take(CRUISE_INTERVAL_SIGN[button_type], self.v_cruise_kph, self.button_timers[button_type]):
        self.v_cruise_kph = self.speed_limit.offer
        self.speed_limit.withdraw()
        self.took_speed_limit = True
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
        self.took_speed_limit = False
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
