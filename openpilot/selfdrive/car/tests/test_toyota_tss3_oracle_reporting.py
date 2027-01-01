import io
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from openpilot.cereal import log
from openpilot.selfdrive.car import toyota_tss3_oracle_auto as auto
from openpilot.selfdrive.car.toyota_tss3_oracle_status import STATUS_SCHEMA, OracleStatus
from openpilot.selfdrive.ui.mici.layouts.settings import developer
from openpilot.selfdrive.ui.tss3_oracle_runner import (
  CANCEL_FILENAME,
  Tss3OracleRunner,
  request_cooperative_cancel,
)


def status_row(**overrides):
  return {
    "schema": STATUS_SCHEMA, "stage": "done", "title": "Bringup complete",
    "detail": "All checks passed.", "progress": 100, "done": True, "error": False,
    **overrides,
  }


class TestOracleStatus(unittest.TestCase):
  def test_completion_requires_zero_exit(self):
    for returncode in (0, 2):
      with self.subTest(returncode=returncode):
        report = OracleStatus()
        report.feed(json.dumps(status_row(stage="verifying", done=False, progress=70)))
        report.feed(json.dumps(status_row()))
        result = report.finish(returncode)
        self.assertIs(result["done"], returncode == 0)
        self.assertIs(result["error"], returncode != 0)

  def test_bus_sleep_is_neither_installation_success_nor_failure(self):
    for returncode in (0, 2):
      with self.subTest(returncode=returncode):
        report = OracleStatus()
        report.feed(json.dumps(status_row(stage="sleeping", done=False, progress=0)))
        result = report.finish(returncode)
        self.assertFalse(result["done"])
        self.assertIs(result["error"], returncode != 0)
        if returncode == 0:
          self.assertEqual(result["stage"], "sleeping")

  def test_exit_without_completion_is_not_success(self):
    for rows in ([], [status_row(stage="verifying", done=False, progress=70)]):
      with self.subTest(rows=rows):
        report = OracleStatus()
        for row in rows:
          report.feed(json.dumps(row))
        result = report.finish(0)
        self.assertIs(result["error"], True)
        self.assertIs(result["done"], False)

  def test_first_error_wins_over_later_output_and_exit(self):
    error = status_row(stage="error", done=False, error=True, detail="Original backend failure.", progress=0)
    rows = [error, {**error, "detail": "Later failure."}, status_row()]
    for returncode in (0, 2):
      with self.subTest(returncode=returncode):
        report = OracleStatus()
        updates = [update for row in rows if (update := report.feed(json.dumps(row))) is not None]
        self.assertEqual(updates, [error])
        self.assertEqual(report.finish(returncode), error)

  def test_last_diagnostic_is_preserved_across_blank_lines(self):
    report = OracleStatus()
    report.feed("Earlier diagnostic")
    diagnostic = json.dumps({"error": "permission denied opening log file"})
    report.feed(diagnostic)
    report.feed(" \n")
    result = report.finish(1)
    self.assertIs(result["error"], True)
    self.assertIn(diagnostic, result["detail"])
    self.assertNotIn("Earlier diagnostic", result["detail"])

  def test_malformed_status_cannot_report_success(self):
    for overrides in (
      {"progress": "not-a-number"}, {"progress": None}, {"progress": True},
      {"done": "false"}, {"error": "false"}, {"done": True, "error": True},
      {"title": []}, {"stage": "verifying", "done": True},
    ):
      with self.subTest(overrides=overrides):
        report = OracleStatus()
        self.assertIsNone(report.feed(json.dumps(status_row(**overrides))))
        result = report.finish(0)
        self.assertIs(result["error"], True)
        self.assertIs(result["done"], False)


class TestOracleUiReporting(unittest.TestCase):
  def test_completion_is_not_displayed_before_process_exit(self):
    runner = Tss3OracleRunner(start=False)

    def wait_for_exit():
      status = runner.snapshot()
      self.assertEqual(status["stage"], "finishing")
      self.assertIs(status["done"], False)
      return 0

    runner._proc = Mock(stdout=io.StringIO(json.dumps(status_row()) + "\n"), wait=wait_for_exit)
    runner._reader()
    self.assertIs(runner.snapshot()["done"], True)

  def test_missing_kit_still_opens_actionable_error_page(self):
    page = object()
    with patch.object(developer.ui_state, "is_offroad", return_value=True), \
         patch.object(developer, "tool_available", return_value=False), \
         patch.object(developer, "Tss3OracleBringupPage", return_value=page), \
         patch.object(developer.gui_app, "push_widget") as push_widget:
      developer.DeveloperLayoutMici._on_tss3_oracle_bringup(object())
    push_widget.assert_called_once_with(page)


class TestOracleLifecycleGuards(unittest.TestCase):
  def test_manual_cancel_is_cooperative_file_request(self):
    with tempfile.TemporaryDirectory() as td:
      run_dir = Path(td) / "run"
      request_cooperative_cancel(run_dir)
      self.assertEqual((run_dir / CANCEL_FILENAME).read_text(encoding="utf-8"), "cancel\n")


class TestAutoArm(unittest.TestCase):
  def test_arms_only_while_off_and_awake(self):
    state = auto.OffButAwake()
    # ignition, frames received so far, arm
    for ignition, rx_cnt, expected in ((False, 100, False),  # one reading can't tell
                                       (False, 100, False),  # asleep
                                       (False, 104, True),   # woke up
                                       (True, 200, False),   # on
                                       (False, 300, True),   # switched off
                                       (False, 0, False)):   # the panda restarted
      ps = log.PandaState.new_message(ignitionLine=ignition, canState0={"totalRxCnt": rx_cnt})
      self.assertEqual(state.update(ps), expected, (ignition, rx_cnt))

  def run_tool(self, script: str, exiting: threading.Event | None = None):
    with tempfile.TemporaryDirectory() as td:
      root = Path(td)
      tool = root / "tool"
      tool.write_text("#!/usr/bin/env bash\n[[ $1 == ui-auto ]] || exit 9\nmkdir -p $2\n" + script)
      tool.chmod(0o755)
      with patch.object(auto, "TOOL_PATH", tool), patch.object(auto, "RUN_ROOT", root / "runs"):
        status = auto.arm(exiting or threading.Event())
      if exiting is not None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not list(root.glob("runs/*/finished")):
          time.sleep(0.01)
      return status, sorted(p.name.split("-")[-1].split(".")[-1] if p.suffix else p.name for p in (root / "runs").rglob("*") if p.is_file())

  def test_results(self):
    done = json.dumps(status_row())
    error = json.dumps(status_row(stage="error", done=False, error=True, progress=0))
    asleep = json.dumps(status_row(stage="sleeping", done=False, progress=0))
    for script, stage, left in ((f"echo '{done}'", "done", ["log"]),
                                (f"echo '{error}'; exit 2", "error", ["log"]),
                                ("echo usage; exit 2", "error", ["log"]),  # a kit without ui-auto
                                (f"echo '{asleep}'", "sleeping", [])):  # nothing worth keeping
      with self.subTest(script=script):
        status, files = self.run_tool(script)
        self.assertEqual((status["stage"], files), (stage, left))

  def test_exit_asks_the_bringup_to_stop_and_never_kills_it(self):
    exiting = threading.Event()
    exiting.set()
    status, files = self.run_tool("while [[ ! -f $2/cancel-requested ]]; do sleep 0.01; done; sleep 0.3; echo still here; touch $2/finished", exiting)
    self.assertIsNone(status)
    self.assertIn("finished", files)


if __name__ == "__main__":
  unittest.main()
