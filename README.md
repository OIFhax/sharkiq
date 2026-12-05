[![codecov](https://codecov.io/gh/sharkiqlibs/sharkiq/graph/badge.svg?token=DO96BWVXA7)](https://codecov.io/gh/sharkiqlibs/sharkiq)
[![PyPI](https://img.shields.io/pypi/v/sharkiq)](https://pypi.org/project/sharkiq/)
[![PyPI - Downloads](https://img.shields.io/pypi/dm/sharkiq)](https://pypi.org/project/sharkiq/)
[![GitHub](https://img.shields.io/github/license/sharkiqlibs/sharkiq)](https://github.com/sharkiqlibs/sharkiq)
[![Documentation](https://img.shields.io/badge/Documentation-2c3e50)](https://sharkiqlibs.github.io/sharkiq/)
# sharkiq
Unofficial SDK for Shark IQ robot vacuums, designed primarily to support an integration for [Home Assistant](https://www.home-assistant.io/).

This library is heavily based off of [sharkiq](https://github.com/ajmarks/sharkiq) by [@ajmarks](https://github.com/ajmarks), with a few minor changes to allow it to work on newer versions of the Shark API.

## Installation

```bash
pip install sharkiq
```

## Usage
Examples can be found in the [examples directory](examples/).

### Browser sign-in

Use the authorization-code flow to sign in on Shark's own page. For each attempt,
keep the verifier and state private until the browser returns the complete redirect
URL. Pass that URL, the original state and the same region to the callback parser.

```python
verifier, challenge = Auth0Client.generate_pkce_pair()
state = Auth0Client.generate_state()
login_url = Auth0Client.build_authorize_url(europe, challenge, state)
# Show login_url to the account owner. Collect the redirect URL privately.
code = Auth0Client.parse_callback(redirect_url, state, europe)
api = get_ayla_api(websession=session, europe=europe, on_auth0_token_update=save_token)
await api.async_sign_in_with_code(code, verifier)
```

Store the refresh token in a private credential store from the synchronous
`save_token` callback. On the next start, pass the saved value as
`auth0_refresh_token` and the same callback to `get_ayla_api()`, then await
`api.async_sign_in()`. The callback receives each rotated token as soon as
Shark returns it. If the SDK raises `SharkIqReauthRequiredError`, ask the
account owner to sign in again.

## Device discovery

After signing in, call `await api.async_get_devices()` to list devices on Ayla.
Accounts on Shark’s newer device service may return an empty Ayla list.
Use the same signed-in client to list those vacuums:

```python
from sharkiq import SkegoxApi

vacuums = await SkegoxApi(api).async_get_devices()
for vacuum in vacuums:
    print(vacuum.name, vacuum.state.value)
```

The newer device client is adapted from the MIT-licensed browser-sign-in
branch of [An-nym-us/sharkiq](https://github.com/An-nym-us/sharkiq/tree/4f2c18a19f30611d95da2bc71684cd270d71f0a3).
The device protocol was also documented by [shark2mqtt](https://github.com/CamSoper/shark2mqtt)
and [sharkiqlibs/sharkiq PR 153](https://github.com/sharkiqlibs/sharkiq/pull/153).

## Documentation
You can view the latest documentation [here](https://sharkiqlibs.github.io/sharkiq/).

## TODOs:
 * Add support for mapping
 * Once we have mapping, it may be possible to use the RSSI property combined with an increased update frequency
 to generate a wifi strength heatmap.  Kind of orthogonal to the main purpose, but I really want to do this.
 
## License
[MIT](https://choosealicense.com/licenses/mit/)