import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from openpilot.common.params import Params
from openpilot.common.prefix import OpenpilotPrefix
from openpilot.selfdrive.navigation import destinations
from openpilot.selfdrive.navigation.destinations import (
  MAX_RECENTS, Places, clear_trip, get_trip, main, make_stop, nav_error, next_stop, parse_maps_link, search, set_trip,
)

SEARCHED = {'features': [
  {'geometry': {'coordinates': [-1.0, 1.0]}, 'properties': {
    'name': 'Taco Bell', 'full_address': '1 Main St, Springfield, United States',
    'coordinates': {'routable_points': [{'latitude': 1.001, 'longitude': -1.001}]}}},
  {'geometry': {'coordinates': [-2.0, 2.0]}, 'properties': {'name': 'Springfield', 'place_formatted': 'United States'}},
]}


class TestDestinations(unittest.TestCase):
  def setUp(self):
    self.enterContext(OpenpilotPrefix())
    self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'navigation'
    self.enterContext(patch.object(destinations, 'navigation_path', return_value=self.path))
    self.enterContext(patch.object(destinations, 'nav_api', return_value=('https://host', 'token')))
    self.params = Params()
    self.stops = [make_stop(i, -i, f'stop {i}') for i in range(3)]

  def test_trip(self):
    self.assertEqual(get_trip(self.params), [])
    set_trip(self.params, self.stops)
    self.assertEqual(get_trip(self.params), self.stops)
    self.assertEqual(next_stop(self.params), self.stops[1])
    self.assertEqual(get_trip(self.params), self.stops[1:])
    self.params.clear_all()  # the car is turned off
    set_trip(self.params, self.stops[:1])
    self.assertIsNone(next_stop(self.params))
    self.assertEqual(get_trip(self.params), [])
    set_trip(self.params, self.stops)
    clear_trip(self.params)
    self.assertIsNone(self.params.get('NavStops'))

  def test_places(self):
    places = Places()
    self.assertEqual(places.load(), [])
    places.add('home', self.stops[:1], saved=True)
    for i in range(MAX_RECENTS + 3):
      places.add(f'place {i}', self.stops[:1])
    names = [place['name'] for place in places.load()]
    self.assertEqual((names[0], names[-1], len(names)), (f'place {MAX_RECENTS + 2}', 'home', MAX_RECENTS + 1))
    places.add('home', self.stops[:1])  # used again: first, and still saved
    self.assertEqual((places.load()[0]['name'], places.load()[0]['saved']), ('home', True))
    places.remove('home')
    self.assertNotIn('home', [place['name'] for place in places.load()])
    places.path.write_text('broken')
    self.assertEqual(places.load(), [])

  def test_places_of_a_chain(self):
    places = Places()
    first, second = ([make_stop(latitude, -97.0, 'Taco Bell')] for latitude in (37.0, 37.1))
    places.add('Taco Bell', first, address='1 Main St, Springfield')
    places.add('Taco Bell', second)
    places.set_saved(places.load()[1], True)
    places.add('Taco Bell', [make_stop(37.0001, -97.0, 'Taco Bell')])  # another door of the first
    self.assertEqual([(p['stops'][0]['latitude'], p['saved'], p['address']) for p in places.load()],
                     [(37.0001, True, '1 Main St, Springfield'), (37.1, False, '')])
    places.add('Taco Bell', second, saved=True)  # the name is for this one now
    self.assertEqual([p['stops'] for p in places.load()], [second])
    places.remove_place(places.load()[0])
    self.assertEqual(places.load(), [])

  def test_find_place(self):
    places = Places()
    places.add("Love's Travel Stop", self.stops[:1], address='1 Main St, Springfield')
    places.add('In-N-Out Burger', self.stops[1:2])
    places.add('Lovely Cafe', self.stops[2:])
    for text, name in [('loves', "Love's Travel Stop"), ('lov', 'Lovely Cafe'), ('stop main', "Love's Travel Stop"), ('in n out', 'In-N-Out Burger'),
                       ('1 ma', "Love's Travel Stop"), ('taco', None), ('', None), ('-', None)]:
      place = places.find(text)
      self.assertEqual(place and place['name'], name)

  def test_search(self):
    with patch('requests.get') as get:
      get.return_value.json.return_value = SEARCHED
      first, second = search('taco bell', None, near=(-1.5, 1.5))
    self.assertEqual(first, {'latitude': 1.001, 'longitude': -1.001, 'place_name': 'Taco Bell', 'address': '1 Main St, Springfield'})
    self.assertEqual((second['latitude'], second['longitude']), (2.0, -2.0))
    self.assertEqual(get.call_args.kwargs['params']['proximity'], '-1.50000,1.50000')

  def test_errors(self):
    forbidden = requests.HTTPError('token', response=MagicMock(status_code=403))
    for error, message in [(forbidden, 'needs comma prime'), (requests.HTTPError('token', response=MagicMock(status_code=500)), 'search failed'),
                           (requests.ConnectionError('token'), 'no connection'), (KeyError('features'), 'search failed')]:
      self.assertEqual(nav_error(error), message)
    with patch('requests.get', side_effect=forbidden), patch('builtins.print') as output:
      self.assertEqual(main(['taco bell']), 1)
      output.assert_called_once_with('needs comma prime')

  def test_maps_links(self):
    maps = 'https://www.google.com/maps'
    for link, stops in [
      (f'{maps}/dir/?api=1&origin=1+Main+St&destination=2+Oak+St+Wichita+KS&travelmode=driving', ['2 Oak St Wichita KS']),
      (f'{maps}/dir/?api=1&destination=37.5,-97.25&waypoints=Liberal+KS%7C35.1,-103.7', ['Liberal KS', make_stop(35.1, -103.7), make_stop(37.5, -97.25)]),
      (f'{maps}/dir/Start/2+Oak+St,+Town/@37,-97,8z/data=!4m2!1m5!1m1!1s0x1:0x2!2m2!1d-97.4!2d37.6!1m5!1m1!1s0x3:0x4!2m2!1d-100.9!2d37.1!3e0',
       [make_stop(37.1, -100.9, '2 Oak St')]),
      (f'{maps}/dir/37.6,-97.4/Oak/@37,-97,8z/data=!4m2!1m5!1m1!1s0x3:0x4!2m2!1d-100.9!2d37.1!3e0', [make_stop(37.1, -100.9, 'Oak')]),
      (f'{maps}/dir/Start/A/B/', ['A', 'B']),
      (f'{maps}/dir//A/', ['A']),
      (f'{maps}/place/Taco+Bell,+Main+St/@37.1,-97.1,17z/data=!3m1!4b1!4m6!3m5!1s0x1:0x2!8m2!3d37.2!4d-97.2', [make_stop(37.2, -97.2, 'Taco Bell')]),
      (f'{maps}?q=37.2,-97.2', [make_stop(37.2, -97.2)]),
    ]:
      with self.subTest(link):
        self.assertEqual(parse_maps_link(link), stops)
    with patch('requests.get', return_value=MagicMock(url=f'{maps}/dir//A/')):
      self.assertEqual(parse_maps_link('https://maps.app.goo.gl/abc'), ['A'])
    for link in ('https://example.com/maps/dir/A/B', 'https://notgoogle.com/maps/dir/A/B', maps, f'{maps}?q=97.2,-197.2'):
      with self.subTest(link), self.assertRaises(ValueError):
        parse_maps_link(link)

  def test_command(self):
    with patch('builtins.print'):
      self.assertEqual(main(['https://www.google.com/maps/dir/?api=1&destination=3,-3&waypoints=1,-1|2,-2']), 0)
      self.assertEqual([stop['latitude'] for stop in get_trip(self.params)], [1, 2, 3])
      with patch('requests.get') as get:
        get.return_value.json.return_value = SEARCHED
        self.assertEqual(main(['add', 'taco', 'bell']), 0)
      self.assertEqual([stop['place_name'] for stop in get_trip(self.params)], ['Taco Bell', '', '', ''])
      main(['next'])
      self.assertEqual(len(get_trip(self.params)), 3)
      main(['clear'])
      self.assertEqual(get_trip(self.params), [])
      main(['save', 'day 2', 'https://www.google.com/maps/dir/?api=1&destination=3,-3&waypoints=1,-1'])
      self.assertEqual(get_trip(self.params), [])
      main(['Day', '2'])
      self.assertEqual(len(get_trip(self.params)), 2)
      with patch('requests.get') as get:
        get.return_value.json.return_value = {'features': []}
        self.assertEqual(main(['nowhere']), 1)
      self.assertEqual(len(get_trip(self.params)), 2)  # kept
