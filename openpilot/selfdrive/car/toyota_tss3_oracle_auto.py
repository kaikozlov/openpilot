"""Arms the TSS3 signer by itself while the car is off.

It runs the same bringup as the ARM button, for as long as the car is off but
awake. The manager only runs this offroad, so nothing is carried over from one
drive to the next: whether to arm is read from the panda every time.
"""
import shutil
import signal
import subprocess
import threading
import time
from typing import Any

from opendbc.car.structs import car
import openpilot.cereal.messaging as messaging
from openpilot.common.params import Params
from openpilot.common.swaglog import cloudlog
from openpilot.selfdrive.car.toyota_tss3_oracle_kit import oracle_kit_compatibility, tss3_fingerprints
from openpilot.selfdrive.car.toyota_tss3_oracle_status import OracleStatus
from openpilot.selfdrive.ui.tss3_oracle_runner import RUN_ROOT, TOOL_PATH, request_cooperative_cancel

RETRY_SECONDS = 5.


def is_tss3(params: Params) -> bool:
  CP_bytes = params.get("CarParamsPersistent")
  return CP_bytes is not None and messaging.log_from_bytes(CP_bytes, car.CarParams).carFingerprint in tss3_fingerprints()


class OffButAwake:
  """Ignition is off and the car's own frames are still arriving."""
  def __init__(self):
    self._rx_cnt: int | None = None

  def update(self, ps) -> bool:
    last, self._rx_cnt = self._rx_cnt, ps.canState0.totalRxCnt + ps.canState1.totalRxCnt + ps.canState2.totalRxCnt
    return not (ps.ignitionLine or ps.ignitionCan) and last is not None and self._rx_cnt > last


def arm(exiting: threading.Event) -> dict[str, Any] | None:
  """Stay armed until the car starts or goes to sleep. None if asked to exit."""
  name = f"auto-{time.strftime('%Y%m%dT%H%M%S', time.localtime())}-{time.monotonic_ns()}"
  run_dir, log_path = RUN_ROOT / name, RUN_ROOT / f"{name}.log"
  RUN_ROOT.mkdir(parents=True, exist_ok=True)
  # Its own session, and a file for its output: once the EPS is in its bootloader
  # the bringup has to finish, with or without us.
  with log_path.open("wb") as log:
    proc = subprocess.Popen([str(TOOL_PATH), "ui-auto", str(run_dir)], cwd=TOOL_PATH.parent,
                            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
  while proc.poll() is None:
    if exiting.wait(0.1):
      request_cooperative_cancel(run_dir)
      return None

  report = OracleStatus()
  for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
    report.feed(line)
  status = report.finish(proc.returncode)
  if status["stage"] == "sleeping":  # the car was never started
    shutil.rmtree(run_dir, ignore_errors=True)
    log_path.unlink()
  return status


def main() -> None:
  exiting = threading.Event()
  for sig in (signal.SIGINT, signal.SIGTERM):
    signal.signal(sig, lambda *_: exiting.set())

  compatible, detail = oracle_kit_compatibility(TOOL_PATH)
  if not compatible or not is_tss3(Params()):
    cloudlog.error(f"tss3 auto-arm is off: {detail or 'not a TSS3 car'}")
    exiting.wait()
    return

  sm = messaging.SubMaster(["pandaStates"])
  car_state = OffButAwake()
  while not exiting.is_set():
    sm.update(1000)
    if not sm.updated["pandaStates"] or len(sm["pandaStates"]) == 0 or not car_state.update(sm["pandaStates"][0]):
      continue

    status = arm(exiting)
    car_state = OffButAwake()
    if status is not None:
      cloudlog.event("tss3 auto-arm", stage=status["stage"], detail=status["detail"], error=status["error"])
      if status["error"]:
        exiting.wait(RETRY_SECONDS)


if __name__ == "__main__":
  main()
