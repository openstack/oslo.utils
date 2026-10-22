# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import ssl

from oslo_utils import sslutils
from oslo_utils.tests import base as test_base


class SSLUtilsTest(test_base.BaseTestCase):
    def test_get_tls_version(self):
        for ver, expected in (
            ('1.2', ssl.TLSVersion.TLSv1_2),
            ('1.3', ssl.TLSVersion.TLSv1_3),
        ):
            with self.subTest(ver=ver, expected=expected):
                self.assertEqual(expected, sslutils.get_tls_version(ver))

    def test_get_tls_version_invalid(self):
        for ver in ('1', '1.1', '1.4', '1.2a', 1.2, 'bad'):
            with self.subTest(ver=ver):
                self.assertRaises(ValueError, sslutils.get_tls_version, ver)
