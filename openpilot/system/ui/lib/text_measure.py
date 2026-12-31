from functools import lru_cache

import raylib_nb as rl
from openpilot.system.ui.lib.application import FONT_SCALE, FontWeight, font_fallback, gui_app

_cache: dict[int, rl.Vector2] = {}


def measure_text_cached(font: rl.Font, text: str, font_size: int, spacing: float = 0) -> rl.Vector2:
  """Caches text measurements to avoid redundant calculations."""
  font = font_fallback(font)
  spacing = round(spacing, 4)
  key = hash((font.texture.id, text, font_size, spacing))
  if key in _cache:
    return _cache[key]

  result = rl.measure_text_ex(font, text, font_size * FONT_SCALE, spacing)  # noqa: TID251

  _cache[key] = result
  return result


@lru_cache(maxsize=256)
def fit_text(weight: FontWeight, text: str, size: int, min_size: int, width: float) -> tuple[str, int]:
  """The text and its size to fit a width: smaller, then cut."""
  font = gui_app.font(weight)
  while size > min_size and measure_text_cached(font, text, size).x > width:
    size -= 1
  if measure_text_cached(font, text, size).x > width:
    while text and measure_text_cached(font, text + '...', size).x > width:
      text = text[:-1]
    text = text.rstrip() + '...'
  return text, size
