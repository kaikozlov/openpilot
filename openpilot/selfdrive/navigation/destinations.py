#!/usr/bin/env python3
"""Where the car is going: the destination, the stops after it, and the places to pick from."""
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, unquote_plus, urlparse

import requests

from openpilot.common.api import API_HOST, Api
from openpilot.common.hardware import PC
from openpilot.common.hardware.hw import Paths
from openpilot.common.params import Params
from openpilot.common.utils import atomic_write

MAX_RECENTS = 12
GOOGLE_MAPS_HOSTS = ('google.com', 'goo.gl')
COORDINATES = re.compile(r'(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)')

Stop = dict[str, float | str]  # latitude, longitude, place_name


def navigation_path() -> Path:
  return Path(Paths.comma_home() if PC else '/data') / 'navigation'


def nav_api(dongle_id: str | None) -> tuple[str, str]:
  """(host, token) of the Mapbox API, through comma's servers without a token of your own"""
  if (token := os.environ.get('MAPBOX_TOKEN')) is not None:
    return 'https://api.mapbox.com', token
  return API_HOST.rstrip('/') + '/v1/nav', Api(dongle_id).get_token()


def make_stop(latitude: float, longitude: float, place_name: str = '') -> Stop:
  if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
    raise ValueError('coordinates out of range')
  return {'latitude': latitude, 'longitude': longitude, 'place_name': place_name}


def stop_name(stop: Stop) -> str:
  return str(stop.get('place_name') or f"{stop['latitude']:.4f}, {stop['longitude']:.4f}")


def nav_error(error: Exception) -> str:
  """For people. An exception from requests has the URL, with the token in it."""
  if isinstance(error, requests.HTTPError) and error.response is not None and error.response.status_code in (401, 403):
    return 'needs comma prime'
  return 'no connection' if isinstance(error, (requests.ConnectionError, requests.Timeout)) else 'search failed'


# *** the trip ***

def get_trip(params: Params) -> list[Stop]:
  destination = params.get('NavDestination')
  return [destination, *(params.get('NavStops') or [])] if destination is not None else []


def set_trip(params: Params, stops: list[Stop]):
  if not stops:
    clear_trip(params)
    return
  params.put('NavStops', stops[1:], block=True)
  params.put('NavDestination', stops[0], block=True)


def clear_trip(params: Params):
  params.remove('NavStops')
  params.remove('NavDestination')


def next_stop(params: Params) -> Stop | None:
  """Go on to the stop after the current one, or end the trip at the last."""
  stops = get_trip(params)[1:]
  set_trip(params, stops)
  return stops[0] if stops else None


# *** places ***

SAME_PLACE = 0.002  # degrees, two hundred meters


def _words(text: str) -> list[str]:
  return re.findall(r'\w+', re.sub(r"['’]", '', text.lower()))


def _same_place(a: dict, b: dict) -> bool:
  """Two of a chain have the same name."""
  stop, other = a['stops'][-1], b['stops'][-1]
  return a['name'] == b['name'] and all(abs(float(stop[key]) - float(other[key])) < SAME_PLACE for key in ('latitude', 'longitude'))


class Places:
  """Recent and saved places, newest first. A place is {name, stops, address}, and more than one stop makes it a trip."""

  def __init__(self, path: Path | None = None):
    self.path = path or navigation_path() / 'places.json'

  def load(self) -> list[dict]:
    try:
      return [p for p in json.loads(self.path.read_text()) if p['name'] and p['stops']]
    except (OSError, ValueError, KeyError, TypeError):
      return []

  def add(self, name: str, stops: list[Stop], saved: bool = False, address: str = ''):
    """saved: under this name, instead of what had it before."""
    place = {'name': name, 'stops': stops, 'saved': saved, 'address': address}
    known, others = [], []
    for p in self.load():
      (known if _same_place(p, place) or (saved and p['name'] == name) else others).append(p)
    place['saved'] = saved or any(p.get('saved') for p in known)
    place['address'] = address or next((p['address'] for p in known if p.get('address') and _same_place(p, place)), '')
    places = [place, *others]
    recents = [p for p in places if not p.get('saved')][MAX_RECENTS:]
    self._write([p for p in places if p not in recents])

  def set_saved(self, place: dict, saved: bool):
    self._write([{**p, 'saved': saved} if _same_place(p, place) else p for p in self.load()])

  def remove(self, name: str):
    self._write([p for p in self.load() if p['name'] != name])

  def remove_place(self, place: dict):
    self._write([p for p in self.load() if not _same_place(p, place)])

  def find(self, text: str) -> dict | None:
    """The first with words that start like those of the text."""
    words = _words(text)
    for place in sorted(self.load(), key=lambda p: not p.get('saved')) if words else ():
      known = _words(f"{place['name']} {place.get('address', '')}")
      if all(any(k.startswith(word) for k in known) for word in words):
        return place
    return None

  def _write(self, places: list[dict]):
    self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with atomic_write(str(self.path), overwrite=True) as f:
      json.dump(places, f, indent=2)


def search(query: str, dongle_id: str | None, near: tuple[float, float] | None = None, limit: int = 6) -> list[dict]:
  """Places for a text, best first: stops with the address too. near is a (longitude, latitude)."""
  host, token = nav_api(dongle_id)
  params = {'access_token': token, 'q': query, 'limit': str(limit)}
  if near is not None:
    params['proximity'] = f'{near[0]:.5f},{near[1]:.5f}'
  response = requests.get(host + '/search/searchbox/v1/forward', params=params, timeout=10)
  response.raise_for_status()
  results = []
  for feature in response.json().get('features', []):
    longitude, latitude = feature['geometry']['coordinates']
    properties = feature['properties']
    # where a car can get to, rather than the middle of the building
    routable = (properties.get('coordinates') or {}).get('routable_points') or []
    if routable:
      longitude, latitude = routable[0]['longitude'], routable[0]['latitude']
    address = str(properties.get('full_address') or properties.get('place_formatted') or '').removesuffix(', United States')
    results.append({**make_stop(latitude, longitude, str(properties.get('name') or query)), 'address': address})
  return results


def parse_maps_link(link: str) -> list[Stop | str]:
  """The stops of a Google Maps link in order, without its start. The ones without coordinates are texts to search for."""
  url = urlparse(link)
  if url.hostname is None or not any(url.hostname == host or url.hostname.endswith('.' + host) for host in GOOGLE_MAPS_HOSTS):
    raise ValueError('not a Google Maps link')
  if url.hostname.endswith('goo.gl'):  # a share link
    url = urlparse(requests.get(link, timeout=10).url)

  def stop(text: str) -> Stop | str:
    match = COORDINATES.fullmatch(text.strip())
    return make_stop(float(match[1]), float(match[2])) if match else text.strip()

  query = {key: values[0] for key, values in parse_qs(url.query).items()}
  if 'destination' in query:
    return [stop(text) for text in [*filter(None, query.get('waypoints', '').split('|')), query['destination']]]

  if '/maps/dir/' in url.path:
    path, _, data = url.path.split('/maps/dir/')[1].partition('/data=')
    names = [unquote_plus(part) for part in path.split('/@')[0].split('/')]
    stops = [stop(name) for name in names if name]
    # the data has the coordinates of the stops, of all or only of those the link does not spell out as coordinates
    texts = [i for i, s in enumerate(stops) if isinstance(s, str)]
    coordinates = re.findall(r'!1d(-?\d+(?:\.\d+)?)!2d(-?\d+(?:\.\d+)?)', data)
    places = next((places for places in (list(range(len(stops))), texts) if len(places) == len(coordinates)), [])
    for i, (longitude, latitude) in zip(places, coordinates, strict=True) if places else ():
      name = stops[i]
      stops[i] = make_stop(float(latitude), float(longitude), name.split(',')[0] if isinstance(name, str) else '')
    return stops[1:] if names[0] else stops  # the start is empty when it is the current place

  if (match := re.search(r'/maps/place/([^/]+)', url.path)) is not None:
    pin = re.search(r'!3d(-?\d+\.\d+)!4d(-?\d+\.\d+)', url.path)
    name = unquote_plus(match[1])
    return [make_stop(float(pin[1]), float(pin[2]), name.split(',')[0])] if pin else [stop(name)]
  if 'q' in query or 'query' in query:
    return [stop(query.get('q') or query['query'])]
  raise ValueError('no destination in this link')


def resolve(text: str, dongle_id: str | None, near: tuple[float, float] | None = None) -> list[Stop]:
  """The stops for a Google Maps link, coordinates, or a text to search for."""
  if text.startswith(('http://', 'https://')):
    stops = parse_maps_link(text)
  else:
    match = COORDINATES.fullmatch(text.strip())
    stops = [make_stop(float(match[1]), float(match[2])) if match else text]
  resolved: list[Stop] = []
  for stop in stops:
    if isinstance(stop, str):
      results = search(stop, dongle_id, near, limit=1)
      if not results:
        raise ValueError(f'nothing found for "{stop}"')
      stop = results[0]
    resolved.append(stop)
    near = (float(stop['longitude']), float(stop['latitude']))
  if not resolved:
    raise ValueError('no destination in this link')
  return resolved


USAGE = """usage: destinations.py [command]
  <google maps link | search text | lat,lon | saved place>   go there, through all of a link's stops
  add <same>            stop there first, then go on with the trip
  save <name> <same>    save it as a place, without going there
  places | forget <name>
  next | clear          go on to the next stop | end the trip
without a command: show the trip"""


def main(args: list[str]) -> int:
  params, places = Params(), Places()
  command, rest = (args[0], args[1:]) if args else ('', [])
  known = {place['name'].lower(): place['stops'] for place in reversed(places.load())}

  def stops_for(words: list[str]) -> list[Stop]:
    text = ' '.join(words)
    return known.get(text.lower()) or resolve(text, params.get('DongleId'))

  try:
    if command in ('-h', '--help', 'help') or (command in ('add', 'forget') and not rest) or (command == 'save' and len(rest) < 2):
      print(USAGE)
      return 1
    if command == 'places':
      for place in places.load():
        print(f"{place['name']}: {' > '.join(map(stop_name, place['stops']))}")
      return 0
    if command == 'forget':
      places.remove(' '.join(rest))
      return 0
    if command == 'save':
      stops = stops_for(rest[1:])
      places.add(rest[0], stops, saved=True)
      print(f"saved {rest[0]}: {' > '.join(map(stop_name, stops))}")
      return 0
    if command == 'next':
      next_stop(params)
    elif command == 'clear':
      clear_trip(params)
    elif command == 'add':
      set_trip(params, stops_for(rest) + get_trip(params))
    elif command:
      set_trip(params, stops_for(args))
  except requests.RequestException as e:
    print(nav_error(e))
    return 1
  except ValueError as e:
    print(e)
    return 1

  trip = get_trip(params)
  for i, stop in enumerate(trip):
    print(f"{i + 1}. {stop_name(stop)}{'  <- going here' if i == 0 else ''}")
  if not trip:
    print('no destination')
  if not params.get_bool('NavigationEnabled'):
    print('navigation is off: Settings > developer')
  return 0


if __name__ == '__main__':
  sys.exit(main(sys.argv[1:]))
