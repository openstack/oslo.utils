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


_TLS_VERSION_MAP = {
    '1.2': ssl.TLSVersion.TLSv1_2,
    '1.3': ssl.TLSVersion.TLSv1_3,
}

ALL_TLS_VERSIONS = list(_TLS_VERSION_MAP.keys())


def get_tls_version(version: str) -> ssl.TLSVersion:
    """Convert TLS version string to ssl.TLSVersion enum.

    :param version: version string
    :returns: ssl.TLSVersion enum
    :raises ValueError: if the version string is invalid

    .. versionadded:: 10.3.0
    """
    try:
        return _TLS_VERSION_MAP[version]
    except KeyError:
        raise ValueError(f"Unsupported tls version: {version}")
