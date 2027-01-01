"""Cards as wide as the screen, for vertical lists with more to read than the big buttons."""
from collections.abc import Callable
from functools import cache
from itertools import pairwise

import numpy as np
import raylib_nb as rl

from openpilot.selfdrive.navigation.renderer import draw_segments
from openpilot.selfdrive.ui.mici.layouts.offroad_alerts import card_texture, draw_card
from openpilot.selfdrive.ui.mici.onroad.maneuver_icon import alpha_texture, maneuver_texture
from openpilot.system.ui.lib.application import FontWeight, MousePos, gui_app
from openpilot.system.ui.lib.text_measure import fit_text, measure_text_cached
from openpilot.system.ui.widgets import Widget
from openpilot.system.ui.widgets.scroller import NavScroller

ROW_WIDTH = 520
ROW_HEIGHT = 82
ROW_SPACING = 6
PADDING = 30
ICON_SIZE = 40
ACTION_ICON_SIZE = 34
ACTION_WIDTH = 92  # of the button on the right, with a finger's worth of space

WHITE = rl.Color(255, 255, 255, 235)
GREY = rl.Color(255, 255, 255, 150)
GREEN = rl.Color(118, 240, 160, 255)
RED = rl.Color(255, 122, 110, 255)


def _star(radius: float) -> np.ndarray:
  angle = np.radians(np.arange(11) * 36)
  length = radius * np.where(np.arange(11) % 2, 0.46, 1.0)
  return np.column_stack((20 + length * np.sin(angle), 21 - length * np.cos(angle)))


def _fill(image: np.ndarray, polygon: np.ndarray):
  """Even-odd, with 4x4 samples in a pixel."""
  size = len(image)
  at = (np.arange(size * 4) + 0.5) / 4
  inside = np.zeros((size * 4, size * 4), dtype=bool)
  for (x0, y0), (x1, y1) in pairwise(polygon):
    if y0 != y1:
      rows = (y0 > at) != (y1 > at)
      inside[rows] ^= at[None] < (x0 + (at[rows] - y0) * (x1 - x0) / (y1 - y0))[:, None]
  np.maximum(image, (inside.reshape(size, 4, size, 4).mean(axis=(1, 3)) * 255).astype(np.uint8), out=image)


@cache
def icon_texture(name: str, size: int) -> rl.Texture:
  """White, to tint."""
  if name == 'pin':
    return maneuver_texture(('arrive', 0), size)
  pixels = round(size * gui_app._scale)
  scale = pixels / 40
  image = np.zeros((pixels, pixels), dtype=np.uint8)
  if name == 'arrow':
    _fill(image, np.array([(20, 4), (34, 35), (20, 28), (6, 35), (20, 4)]) * scale)
  elif name == 'star':
    _fill(image, _star(17) * scale)
  else:
    angle = np.radians(np.arange(0, 361, 15))
    lines = {
      'search': [np.column_stack((16 + 10.5 * np.sin(angle), 16 - 10.5 * np.cos(angle))), np.array([(24, 24), (35, 35)])],
      'star_outline': [_star(15.5)],
      'key': [np.column_stack((11 + 7.5 * np.sin(angle), 20 - 7.5 * np.cos(angle))), np.array([(18.5, 20), (35, 20), (35, 27)]),
              np.array([(28, 20), (28, 26)])],
      'undo': [np.array([(15, 6), (6, 15), (15, 24)]), np.array([(7, 15), (24, 15), (30, 17), (33, 22), (33, 26), (30, 31), (24, 33), (16, 33)])],
    }[name]
    for line in lines:
      draw_segments(image, line[:-1] * scale, line[1:] * scale, (1.4 if name == 'star_outline' else 2.4) * scale, 255)
  return alpha_texture(image, size)


@cache
def load_textures():
  """Before the first row shows, as it takes a few frames."""
  for pressed in (False, True):
    card_texture(pressed)
  for name in ('pin', 'search', 'undo'):
    icon_texture(name, ICON_SIZE)
  for name in ('star', 'star_outline'):
    icon_texture(name, ACTION_ICON_SIZE)


class Row(Widget):
  """A name, and in grey what there is to know about it. On the right a text, or a button of its own."""

  def __init__(self, title: str = '', detail: str = '', icon: str | None = None, color: rl.Color = WHITE, height: int = ROW_HEIGHT):
    super().__init__()
    load_textures()
    self.set_rect(rl.Rectangle(0, 0, ROW_WIDTH, height))
    self._click_delay = 0.075
    self.icon = icon
    self.icon_color = WHITE
    self.color = color
    self.title, self.detail, self.note = title, detail, ''
    self._action: Callable[[], None] | None = None
    self._action_icon: str | None = None
    self._action_text = ''
    self._action_color = WHITE
    self._pressed_action = False
    self._shown_at = 0.0

  def set_text(self, title: str, detail: str = '', note: str = ''):
    self.title, self.detail, self.note = title, detail, note

  def set_action(self, callback: Callable[[], None] | None, icon: str | None = None, text: str = '', color: rl.Color = WHITE):
    self._action, self._action_icon, self._action_text, self._action_color = callback, icon, text, color

  def appear(self, delay: float = 0.0):
    """Fades in."""
    self._shown_at = rl.get_time() + delay

  @property
  def _hit_rect(self) -> rl.Rectangle:
    # with half of the space to the rows around it
    rect = rl.Rectangle(self._rect.x, self._rect.y - ROW_SPACING / 2, self._rect.width, self._rect.height + ROW_SPACING)
    return rect if self._parent_rect is None else rl.get_collision_rec(rect, self._parent_rect)

  def _in_action(self, mouse_pos: MousePos) -> bool:
    return self._action is not None and mouse_pos.x > self._rect.x + self._rect.width - ACTION_WIDTH

  def _handle_mouse_press(self, mouse_pos: MousePos):
    self._pressed_action = self._in_action(mouse_pos)

  def _handle_mouse_release(self, mouse_pos: MousePos):
    if self._pressed_action != self._in_action(mouse_pos):
      return  # slid from one to the other
    if self._pressed_action and self._action is not None:
      self._click_release_time = rl.get_time() + 0.075
      self._action()
    else:
      super()._handle_mouse_release(mouse_pos)

  def _render(self, rect: rl.Rectangle):
    draw_card(rect, self.is_pressed and not self._pressed_action)
    left, right = rect.x + PADDING, rect.x + rect.width - PADDING
    middle = rect.y + rect.height / 2

    if self.icon is not None:
      icon = icon_texture(self.icon, ICON_SIZE)
      rl.draw_texture_v(icon, rl.Vector2(left - 4, middle - ICON_SIZE / 2), self.icon_color)
      left += ICON_SIZE + 10

    if self._action is not None:
      right = rect.x + rect.width - ACTION_WIDTH
      center = right + ACTION_WIDTH / 2 - 6
      if self.is_pressed and self._pressed_action:
        rl.draw_circle(int(center), int(middle), 34, rl.Color(255, 255, 255, 50))
      if self._action_icon is not None:
        icon = icon_texture(self._action_icon, ACTION_ICON_SIZE)
        rl.draw_texture_v(icon, rl.Vector2(center - ACTION_ICON_SIZE / 2, middle - ACTION_ICON_SIZE / 2), self._action_color)
      else:
        size = measure_text_cached(gui_app.font(FontWeight.SEMI_BOLD), self._action_text, 32)
        rl.draw_text_ex(gui_app.font(FontWeight.SEMI_BOLD), self._action_text, rl.Vector2(center - size.x / 2, middle - size.y / 2), 32, 0, self._action_color)
    elif self.note:
      size = measure_text_cached(gui_app.font(FontWeight.MEDIUM), self.note, 28)
      right -= size.x
      rl.draw_text_ex(gui_app.font(FontWeight.MEDIUM), self.note, rl.Vector2(right, middle - size.y / 2), 28, 0, GREY)
      right -= 12

    small = rect.height < ROW_HEIGHT
    title, title_size = fit_text(FontWeight.BOLD, self.title, 34 if small else 38, 28, right - left)
    if not self.detail:
      height = measure_text_cached(gui_app.font(FontWeight.BOLD), title, title_size).y
      rl.draw_text_ex(gui_app.font(FontWeight.BOLD), title, rl.Vector2(left, middle - height / 2), title_size, 0, self.color)
    else:
      detail, detail_size = fit_text(FontWeight.ROMAN, self.detail, 24 if small else 27, 23, right - left)
      title_height, detail_height = (measure_text_cached(gui_app.font(weight), text, size).y for weight, text, size in
                                     ((FontWeight.BOLD, title, title_size), (FontWeight.ROMAN, detail, detail_size)))
      y = middle - (title_height + detail_height - 4) / 2
      rl.draw_text_ex(gui_app.font(FontWeight.BOLD), title, rl.Vector2(left, y), title_size, 0, self.color)
      rl.draw_text_ex(gui_app.font(FontWeight.ROMAN), detail, rl.Vector2(left, y + title_height - 4), detail_size, 0, GREY)

    if (shown := (rl.get_time() - self._shown_at) / 0.2) < 1:
      rl.draw_rectangle_rec(rect, rl.Color(0, 0, 0, round(255 * (1 - max(shown, 0.0)))))


class RowScroller(NavScroller):
  def __init__(self):
    super().__init__(horizontal=False, spacing=ROW_SPACING, pad=ROW_SPACING)
