#!/usr/bin/env python3
#
# Copyright VyOS maintainers and contributors <maintainers@vyos.io>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 2 or later as
# published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import os
import unittest

from base_vyostest_shim import VyOSUnitTestSHIM
from vyos.configsession import ConfigSessionError
from vyos.utils.file import read_file
from vyos.utils.process import cmdl, process_named_running

# Suricata renames its main thread, which is also the process name
PROCESS_NAME = 'Suricata-Main'
SURICATA_CONF = '/run/suricata/suricata.yaml'
RULES_DIR = '/var/lib/suricata/rules'
base_path = ['service', 'suricata']
interfaces = ['dum4401', 'dum4402']

# Rules are normally fetched with "update suricata". Suricata does not start
# without a classification file and at least one rule file.
seed_rule = (
    'alert tcp any any -> $HOME_NET $HTTP_PORTS '
    '(msg:"VyOS smoketest"; sid:9000001; rev:1;)\n'
)
seed_files = {
    f'{RULES_DIR}/classification.config': read_file(
        '/etc/suricata/classification.config'
    ),
    f'{RULES_DIR}/suricata.rules': seed_rule,
}


class TestServiceSuricata(VyOSUnitTestSHIM.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()

        # Only remove what this test created
        cls._seeded = []
        cmdl(['mkdir', '-p', RULES_DIR], sudo=True)
        for path, content in seed_files.items():
            if not os.path.exists(path):
                cmdl(['tee', path], input=content, sudo=True)
                cls._seeded.append(path)

        for interface in interfaces:
            cls.cli_set(cls, ['interfaces', 'dummy', interface])

        # ensure we can also run this test on a live system - so lets clean
        # out the current configuration :)
        cls.cli_delete(cls, base_path)

    @classmethod
    def tearDownClass(cls):
        for interface in interfaces:
            cls.cli_delete(cls, ['interfaces', 'dummy', interface])
        for path in cls._seeded:
            cmdl(['rm', '-f', path], sudo=True)
        super().tearDownClass()

    def tearDown(self):
        self.cli_delete(base_path)
        self.cli_commit()

        # service is no longer allowed to run after it was removed
        self.assertFalse(process_named_running(PROCESS_NAME))
        self.assertFalse(os.path.exists(SURICATA_CONF))
        # always forward to base class
        super().tearDown()

    def set_minimal_config(self):
        for interface in interfaces:
            self.cli_set(base_path + ['interface', interface])
        self.cli_set(
            base_path + ['address-group', 'home-net', 'address', '192.0.2.0/24']
        )
        self.cli_set(
            base_path + ['address-group', 'home-net', 'address', '2001:db8::/64']
        )
        self.cli_set(
            base_path + ['address-group', 'external-net', 'group', '!home-net']
        )
        self.cli_set(base_path + ['port-group', 'http-ports', 'port', '80'])
        self.cli_set(base_path + ['port-group', 'http-ports', 'port', '8080'])

    def verify_suricata_config(self):
        # Suricata itself must accept the generated configuration
        cmdl(['suricata', '-T', '-c', SURICATA_CONF, '-l', '/tmp'], sudo=True)
        self.assertTrue(process_named_running(PROCESS_NAME, timeout=30))

    def test_01_mandatory_options(self):
        self.cli_set(base_path + ['log', 'eve', 'type', 'alert'])

        # verify() - no interface configured
        with self.assertRaises(ConfigSessionError):
            self.cli_commit()
        for interface in interfaces:
            self.cli_set(base_path + ['interface', interface])

        # verify() - no address-group configured
        with self.assertRaises(ConfigSessionError):
            self.cli_commit()
        self.cli_set(
            base_path + ['address-group', 'home-net', 'address', '192.0.2.0/24']
        )

        # verify() - no port-group configured
        with self.assertRaises(ConfigSessionError):
            self.cli_commit()
        self.cli_set(base_path + ['port-group', 'http-ports', 'port', '80'])

        self.cli_commit()
        self.verify_suricata_config()

    def test_02_groups(self):
        self.set_minimal_config()
        self.cli_set(base_path + ['address-group', 'http-servers', 'group', 'home-net'])
        self.cli_set(base_path + ['port-group', 'web-ports', 'group', 'http-ports'])
        self.cli_set(base_path + ['port-group', 'web-ports', 'port', '443'])
        self.cli_set(base_path + ['port-group', 'not-web-ports', 'group', '!web-ports'])

        # verify() - reference to an undefined group
        self.cli_set(base_path + ['address-group', 'dns-servers', 'group', 'undefined'])
        with self.assertRaises(ConfigSessionError):
            self.cli_commit()
        self.cli_delete(base_path + ['address-group', 'dns-servers'])

        # verify() - groups which reference each other
        self.cli_set(base_path + ['port-group', 'loop-a', 'group', 'loop-b'])
        self.cli_set(base_path + ['port-group', 'loop-b', 'group', 'loop-a'])
        with self.assertRaises(ConfigSessionError):
            self.cli_commit()
        self.cli_delete(base_path + ['port-group', 'loop-a'])
        self.cli_delete(base_path + ['port-group', 'loop-b'])

        self.cli_commit()

        config = read_file(SURICATA_CONF)
        self.assertIn('HOME_NET: "[192.0.2.0/24,2001:db8::/64]"', config)
        self.assertIn('EXTERNAL_NET: "[!$HOME_NET]"', config)
        self.assertIn('HTTP_SERVERS: "[$HOME_NET]"', config)
        self.assertIn('HTTP_PORTS: "[80,8080]"', config)
        self.assertIn('WEB_PORTS: "[443,$HTTP_PORTS]"', config)
        self.assertIn('NOT_WEB_PORTS: "[!$WEB_PORTS]"', config)
        for interface in interfaces:
            self.assertIn(f'  - interface: {interface}', config)

        self.verify_suricata_config()

    def test_03_eve_log(self):
        log_types = [
            'alert',
            'anomaly',
            'drop',
            'files',
            'http',
            'dns',
            'tls',
            'smtp',
            'ssh',
            'flow',
            'netflow',
        ]
        filename = 'smoketest-eve.json'

        self.set_minimal_config()
        self.cli_set(base_path + ['log', 'eve', 'filename', filename])
        for log_type in log_types:
            self.cli_set(base_path + ['log', 'eve', 'type', log_type])
        self.cli_commit()

        config = read_file(SURICATA_CONF)
        self.assertIn('  - eve-log:', config)
        self.assertIn('      filetype: regular', config)
        self.assertIn(f'      filename: {filename}', config)
        for log_type in log_types:
            self.assertIn(f'        - {log_type}:', config)

        self.verify_suricata_config()


if __name__ == '__main__':
    unittest.main(verbosity=2, failfast=VyOSUnitTestSHIM.TestCase.debug_on())
