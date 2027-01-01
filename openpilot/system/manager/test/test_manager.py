#!/usr/bin/env python3

import os
import unittest
from unittest.mock import patch

from openpilot.common.test import OpenpilotTestCase
from openpilot.common.params import Params
import openpilot.system.manager.manager as manager
from openpilot.system.manager.process import RESTART_PERIOD, PythonProcess, join_process
from openpilot.system.manager.process_config import managed_processes, procs
from openpilot.common.hardware import HARDWARE

os.environ['FAKEUPLOAD'] = "1"


class TestManager(OpenpilotTestCase):
  def setup_method(self):
    HARDWARE.set_power_save(False)

    # ensure clean CarParams
    params = Params()
    params.clear_all()

  def teardown_method(self):
    manager.manager_cleanup()

  def test_duplicate_procs(self):
    assert len(procs) == len(managed_processes), "Duplicate process names"

  def test_set_params_with_default_value(self):
    params = Params()
    params.clear_all()

    os.environ['PREPAREONLY'] = '1'
    manager.main()
    for k in params.all_keys():
      default_value = params.get_default_value(k)
      if default_value is not None:
        assert params.get(k) == default_value
    assert params.get("OpenpilotEnabledToggle")
    assert params.get("RouteCount") == 0

  def test_restart_if_crash(self):
    for restart in (False, True):
      with patch('time.monotonic', return_value=100.):
        p = PythonProcess("crash", "openpilot.does_not_exist", lambda *args: True, restart_if_crash=restart)
        p.start()
        first = p.proc
      assert first is not None
      join_process(first, 10)
      assert first.exitcode == 1
      for t, restarted in ((99. + RESTART_PERIOD, False), (101. + RESTART_PERIOD, restart)):
        with patch('time.monotonic', return_value=t):
          p.start()
        assert (p.proc is not first) == restarted
      p.stop()


if __name__ == "__main__":
  unittest.main()
