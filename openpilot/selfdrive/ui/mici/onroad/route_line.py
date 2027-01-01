"""The outlines of the route on the map, in pixels of the screen: a line with rounded corners, and an arrow along it through a maneuver."""
import math

import numpy as np
import raylib_nb as rl

from openpilot.selfdrive.navigation.model_map import path_distance, points_at

STEP = 1.5  # pixels, between the points of a line
ROUNDED = np.convolve(np.ones(5) / 5, np.ones(5) / 5)  # weights of the points around each, for corners with a radius of about 5 pixels

ROUTE_WIDTH, ARROW_WIDTH = 7.0, 8.4
HEAD_LENGTH, HEAD_WIDTH = 15.0, 21.0
SHORTEST_ARROW = math.ceil(HEAD_LENGTH / STEP) + 2  # points
EDGE = 1.6  # black around them


def smooth(points: np.ndarray, longer: float) -> tuple[np.ndarray, np.ndarray]:
  """The same line with rounded corners, its points evenly spaced along the original. Once longer, for an arrow past its end, and once as it is."""
  distance = path_distance(points)
  if distance[-1] < STEP:
    return np.empty((0, 2)), np.empty((0, 2))
  line = points_at(points, distance, np.linspace(0, distance[-1], math.ceil(distance[-1] / STEP) + 1))
  count = len(line)
  line = np.concatenate([line, line[-1] + (line[-1] - line[-2]) * np.arange(1, math.ceil(longer / STEP) + 1)[:, None]])
  reach = len(ROUNDED) // 2
  line = np.pad(line, ((reach, reach), (0, 0)), mode='reflect', reflect_type='odd')  # the ends stay where they are
  line = np.stack([np.convolve(line[:, i], ROUNDED, 'valid') for i in (0, 1)], -1)
  return line, line[:count]


def _sides(line: np.ndarray, width: float, longer: float = 0.0) -> tuple[np.ndarray, np.ndarray]:
  way = np.gradient(line, axis=0)
  way /= np.maximum(np.hypot(*way.T), 1e-6)[:, None]
  line = line.copy()
  line[0] -= way[0] * longer
  out = way[:, ::-1] * (-width / 2, width / 2)
  return line + out, line - out


def stroke(line: np.ndarray, width: float, soft: float) -> np.ndarray:
  """Around a line. soft: how far outside of it"""
  ends = line.copy()
  ends[-1] += (line[-1] - line[-2]) / max(math.hypot(*(line[-1] - line[-2])), 1e-6) * soft
  left, right = _sides(ends, width + 2 * soft, soft)
  return np.concatenate([left, right[::-1]])


def along(line: np.ndarray, start: float, end: float) -> np.ndarray:
  """The part of a line for an arrow, in pixels along it. It ends at the straight place nearest to its end, as an arrowhead doesn't fit in a bend."""
  back = math.ceil(HEAD_LENGTH / STEP)
  first = round(start / STEP)
  tips = np.arange(first + back, len(line))
  distance = path_distance(line)
  straight = tips[np.hypot(*(line[tips] - line[tips - back]).T) > 0.985 * (distance[tips] - distance[tips - back])]
  if not len(straight):
    return line[:0]
  return line[first:straight[np.argmin(abs(straight - end / STEP))] + 1]


def arrow(line: np.ndarray, grow: float, soft: float) -> np.ndarray:
  """Around a line that ends in an arrowhead, which points along the last of the line. grow: wider on all sides but the start"""
  back = math.ceil(HEAD_LENGTH / STEP)
  grow += soft
  tip, base = line[-1], line[-1 - back]
  way = (tip - base) / max(math.hypot(*(tip - base)), 1e-6)
  across = np.array([-way[1], way[0]])
  slope = HEAD_WIDTH / 2 / HEAD_LENGTH
  before = grow / math.sin(math.atan(slope))
  tip, base = tip + way * before, tip - way * (HEAD_LENGTH + grow)
  corner = across * slope * (HEAD_LENGTH + grow + before)
  left, right = _sides(line[:-back], ARROW_WIDTH + 2 * grow, soft)
  return np.concatenate([left, [base + corner, tip, base - corner], right[::-1]])


def dashes(line: np.ndarray, start: float, dash: float, period: float) -> list[np.ndarray]:
  """Pieces of a line. start: how far into a period it begins"""
  distance = path_distance(line)
  pieces = []
  for at in np.arange(-(start % period), distance[-1], period):
    a, b = max(at, 0.0), min(at + dash, distance[-1])
    if b - a > 0.5:
      pieces.append(points_at(line, distance, np.linspace(a, b, max(2, math.ceil((b - a) / STEP) + 1))))
  return pieces


def fill(inside: np.ndarray, outside: np.ndarray, color: tuple[int, int, int]):
  """An outline with a smooth edge, which fades from the one to the other."""
  opaque = color[0] | color[1] << 8 | color[2] << 16 | 255 << 24
  rl.cpu.polygon(np.ascontiguousarray(inside, dtype=np.float32), np.array([opaque], dtype=np.uint32))
  edge = np.stack([inside, outside], axis=1).reshape(-1, 2)
  edge = np.concatenate([edge, edge[:2]]).astype(np.float32)
  rl.cpu.triangles(edge, np.resize(np.array([opaque, opaque & 0xffffff], dtype=np.uint32), len(edge)), rl.cpu.TRIANGLE_STRIP)
