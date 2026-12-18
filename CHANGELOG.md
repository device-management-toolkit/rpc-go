## [3.1.4](https://github.com/device-management-toolkit/rpc-go/compare/v3.1.3...v3.1.4) (2026-12-17)


### Bug Fixes

* **local:** never fall back to HECI when LMS accepted the connection ([#1770](https://github.com/device-management-toolkit/rpc-go/issues/1770)) ([5c29da1](https://github.com/device-management-toolkit/rpc-go/commit/5c29da19261241e84839722196547850e8a4ec10))

## [3.1.3](https://github.com/device-management-toolkit/rpc-go/compare/v3.1.2...v3.1.3) (2026-12-17)


### Bug Fixes

* **local:** treat an aborted LMS connection as LMS up and warn on HECI fallback ([#1769](https://github.com/device-management-toolkit/rpc-go/issues/1769)) ([5494441](https://github.com/device-management-toolkit/rpc-go/commit/5494441fa3aaed74fa26426fae22623d09aa472f))

## [3.1.2](https://github.com/device-management-toolkit/rpc-go/compare/v3.1.1...v3.1.2) (2026-12-16)


### Bug Fixes

* **heci:** report an uninitialized device on Windows send and receive ([#1768](https://github.com/device-management-toolkit/rpc-go/issues/1768)) ([94575d4](https://github.com/device-management-toolkit/rpc-go/commit/94575d43d867e5575762c056ba30ecb86983719c))

## [3.1.1](https://github.com/device-management-toolkit/rpc-go/compare/v3.1.0...v3.1.1) (2026-12-16)


### Bug Fixes

* continue activation with auth-disabled in Console ([#1761](https://github.com/device-management-toolkit/rpc-go/issues/1761)) ([c1c0f93](https://github.com/device-management-toolkit/rpc-go/commit/c1c0f93ef2919e22971ac86f58b656af7a5c6a2d))

# [3.1.0](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.3...v3.1.0) (2026-12-16)


### Features

* send connectionType when registering device ([#1401](https://github.com/device-management-toolkit/rpc-go/issues/1401)) ([0837192](https://github.com/device-management-toolkit/rpc-go/commit/08371929bb85aab0cb9590291b9bfcf4bc600bb4)), closes [device-management-toolkit/console#843](https://github.com/device-management-toolkit/console/issues/843) [device-management-toolkit/console#1382](https://github.com/device-management-toolkit/console/issues/1382)

## [3.0.3](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.2...v3.0.3) (2026-12-15)


### Bug Fixes

* **local:** detect an LMS connection reset on Windows ([#1737](https://github.com/device-management-toolkit/rpc-go/issues/1737)) ([6e2962c](https://github.com/device-management-toolkit/rpc-go/commit/6e2962c19957a560764a743cd14034ea587ea5b5))

## [3.0.2](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.1...v3.0.2) (2026-12-15)


### Bug Fixes

* **heci:** retry a busy MEI client connect on Windows ([#1736](https://github.com/device-management-toolkit/rpc-go/issues/1736)) ([e368ea7](https://github.com/device-management-toolkit/rpc-go/commit/e368ea73b8847dec06f25f7d2c001fad1dfe447b))

## [3.0.1](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0...v3.0.1) (2026-12-15)


### Bug Fixes

* **internal:** report rejected credentials instead of fallback HTML parse error ([#1754](https://github.com/device-management-toolkit/rpc-go/issues/1754)) ([aa428ca](https://github.com/device-management-toolkit/rpc-go/commit/aa428ca7eec8752a96e3b56a1ab12c892e08d060))

# [3.0.0](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v3.0.0) (2026-11-30)


* feat!: begin 3.0 beta series ([a888af2](https://github.com/device-management-toolkit/rpc-go/commit/a888af26c2a1f98c8fa815172a34cb77fe472f8c))


### Bug Fixes

* Add the support on the connection to /dev/mei1 to /dev/mei0 ([3b77c9c](https://github.com/device-management-toolkit/rpc-go/commit/3b77c9c3cc8f4df95a77b395efeebe29ffe36a6a))
* **cli:** let environment variables override config.yaml values ([#1574](https://github.com/device-management-toolkit/rpc-go/issues/1574)) ([eb4276e](https://github.com/device-management-toolkit/rpc-go/commit/eb4276e5e52f2f9afde1315fb6c341ab9697d5ad))
* close idle WSMAN connections on client Close ([#1670](https://github.com/device-management-toolkit/rpc-go/issues/1670)) ([5200bbf](https://github.com/device-management-toolkit/rpc-go/commit/5200bbf414b22855cef4dead78abbf2a81208b6c)), closes [#1581](https://github.com/device-management-toolkit/rpc-go/issues/1581)
* collect UPID and cert hashes during post-activation sync ([#1555](https://github.com/device-management-toolkit/rpc-go/issues/1555)) ([0ea20c5](https://github.com/device-management-toolkit/rpc-go/commit/0ea20c569e1e96300479d263ab05bc04c8b700af)), closes [#1549](https://github.com/device-management-toolkit/rpc-go/issues/1549)
* copilot fix ([2d4fa93](https://github.com/device-management-toolkit/rpc-go/commit/2d4fa938c8f855bf1c199e1948fdabb6dce3ce8c))
* correct handshake and channel lifecycle in local transport ([8412639](https://github.com/device-management-toolkit/rpc-go/commit/84126399f9221e423f3a317b521df3c00faf387f))
* detect WiFi hardware on wireless-only devices ([#1669](https://github.com/device-management-toolkit/rpc-go/issues/1669)) ([77dae52](https://github.com/device-management-toolkit/rpc-go/commit/77dae52530a78644fe5d032ea928956f1d09a2ad))
* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))
* ensure bounds correctly checked for box output ([#1631](https://github.com/device-management-toolkit/rpc-go/issues/1631)) ([a000b8a](https://github.com/device-management-toolkit/rpc-go/commit/a000b8a3d6309ddf833076d754e36878ceefd75e))
* ensure no password prompt for profile activation ([e7eb579](https://github.com/device-management-toolkit/rpc-go/commit/e7eb579d2d79fb7427cfdf3937e720e45da3be07))
* ensure rps flow works with LME ([846e8d2](https://github.com/device-management-toolkit/rpc-go/commit/846e8d29fff0dc25c5acb6bcab0f5ee1e401dfa1))
* fix review comments ([20ff868](https://github.com/device-management-toolkit/rpc-go/commit/20ff868268196e26fb821b9ae8e9144a0158d038))
* fixed copilot review comments ([1356c48](https://github.com/device-management-toolkit/rpc-go/commit/1356c485c65fd45eccfa26244d62a0751143f9df))
* get change enabled no longer prevents activation ([1b66b58](https://github.com/device-management-toolkit/rpc-go/commit/1b66b588db81a48c5b9d449fea553707b87815bc))
* Instead of hardcode to /dev/mei0 update to support /dev/mei1 to /dev/mei3 ([9f85db7](https://github.com/device-management-toolkit/rpc-go/commit/9f85db7d48a05b295fcdcf279568b2367240e7e4))
* **internal:** correct orchestrator CIRA flag names for configure subprocess ([#1486](https://github.com/device-management-toolkit/rpc-go/issues/1486)) ([ec3b1af](https://github.com/device-management-toolkit/rpc-go/commit/ec3b1afa1d3365fb8151a722c67fb974ab91cacd))
* **internal:** honor firmware status on deactivate and stop-config ([#1462](https://github.com/device-management-toolkit/rpc-go/issues/1462)) ([fd064c3](https://github.com/device-management-toolkit/rpc-go/commit/fd064c3225ba71499c5500a46570e137c610e239))
* **internal:** keep amtinfo output free of log lines ([#1657](https://github.com/device-management-toolkit/rpc-go/issues/1657)) ([4a82ac8](https://github.com/device-management-toolkit/rpc-go/commit/4a82ac8ddb729268ba973c8af2f4d27a9e58a944))
* **internal:** profile orchestration robustness (subprocess model) ([#1464](https://github.com/device-management-toolkit/rpc-go/issues/1464)) ([1f8ddd2](https://github.com/device-management-toolkit/rpc-go/commit/1f8ddd29afde42b0c65b3227b9d6cb5794cd4303))
* **internal:** report an unset UPID OEM ID as Not Set ([#1718](https://github.com/device-management-toolkit/rpc-go/issues/1718)) ([1cb73f3](https://github.com/device-management-toolkit/rpc-go/commit/1cb73f373d71ab6a2da3a6eaa92f245162bb0e66)), closes [device-management-toolkit/deployment#729](https://github.com/device-management-toolkit/deployment/issues/729)
* **internal:** send required settings in configure synchostname ([#1715](https://github.com/device-management-toolkit/rpc-go/issues/1715)) ([42e42be](https://github.com/device-management-toolkit/rpc-go/commit/42e42be4e4b93f3aca713b50425bb57817081989))
* **lme:** add to WaitGroup before sending CHANNEL_OPEN ([#1437](https://github.com/device-management-toolkit/rpc-go/issues/1437)) ([1fab4c8](https://github.com/device-management-toolkit/rpc-go/commit/1fab4c8e4b1ef2c596ce9101193c66560050eea5))
* **lme:** fall back to LME on TLS-enforced AMT when LMS is unavailable ([f1a87e3](https://github.com/device-management-toolkit/rpc-go/commit/f1a87e365fbfd6a0bfabb0d08fa0944ebe6a62cb))
* **lme:** make AMT 18.x LME activation reliable through TLS port switch ([7a279b9](https://github.com/device-management-toolkit/rpc-go/commit/7a279b940ec1eea00c62a8e77bdbb29de71d8c26))
* **lme:** stabilize persistent APF TLS tunnel and channel-close recovery ([379298e](https://github.com/device-management-toolkit/rpc-go/commit/379298ea722f57cf9b083c08fedd98826f062114))
* local activation/deactivation reports the correct outcome ([#1463](https://github.com/device-management-toolkit/rpc-go/issues/1463)) ([d8afbf0](https://github.com/device-management-toolkit/rpc-go/commit/d8afbf0a99ba8ba1f3802a09087e5e0a0e22ea15))
* **local:** local LMS/LME transport reliability and log noise ([#1466](https://github.com/device-management-toolkit/rpc-go/issues/1466)) ([07aa0f4](https://github.com/device-management-toolkit/rpc-go/commit/07aa0f4ee2a153dca1181e28fc78a2385aac5414))
* **local:** report AMT cert errors instead of falling back to HECI ([#1654](https://github.com/device-management-toolkit/rpc-go/issues/1654)) ([364ff4c](https://github.com/device-management-toolkit/rpc-go/commit/364ff4c7343728fdec1dc7654be1ffd0f4855eac))
* pass all passwords via environment variables ([#1474](https://github.com/device-management-toolkit/rpc-go/issues/1474)) ([da05083](https://github.com/device-management-toolkit/rpc-go/commit/da050833f25a495152ac5c0a26395e6374d5abba))
* prevent crash when MEI driver on fresh Windows 11 install is not updated ([4c92093](https://github.com/device-management-toolkit/rpc-go/commit/4c92093b1176de379bf6e0e2ebfeb0df6aafb51d))
* register device with TLS whenever AMT Remote TLS is on ([#1330](https://github.com/device-management-toolkit/rpc-go/issues/1330)) ([7771e1a](https://github.com/device-management-toolkit/rpc-go/commit/7771e1a1f4362bd8290457d7d4d3ce9155c3cde4))
* remove cleartext HTTP from localTransport.go and  engine.go ([19cdbf6](https://github.com/device-management-toolkit/rpc-go/commit/19cdbf6e333068de3048b58f75fed301321fd4fd))
* remove outdated AMT password required text from userCert help ([#1207](https://github.com/device-management-toolkit/rpc-go/issues/1207)) ([dc5e25c](https://github.com/device-management-toolkit/rpc-go/commit/dc5e25c63ac0da75117d4543cbe7f8e82ba186d0)), closes [#1140](https://github.com/device-management-toolkit/rpc-go/issues/1140)
* report sync success and failure clearly ([#1622](https://github.com/device-management-toolkit/rpc-go/issues/1622)) ([3e36039](https://github.com/device-management-toolkit/rpc-go/commit/3e360396c004ab2712f3181aef29f695a60933b8)), closes [#1621](https://github.com/device-management-toolkit/rpc-go/issues/1621)
* retry AMT initialize with backoff ([#1192](https://github.com/device-management-toolkit/rpc-go/issues/1192)) ([2f535c9](https://github.com/device-management-toolkit/rpc-go/commit/2f535c938477794f3e2a4f0db1e2a0f21dadbe39))
* retry Host-Based Configuration on transient AMT firmware errors ([#1278](https://github.com/device-management-toolkit/rpc-go/issues/1278)) ([e2ff23d](https://github.com/device-management-toolkit/rpc-go/commit/e2ff23d5caba1a3688b66132f827ae3e7793456b))
* return an error when CIRA finds fewer than two policies ([#1717](https://github.com/device-management-toolkit/rpc-go/issues/1717)) ([2e3afdd](https://github.com/device-management-toolkit/rpc-go/commit/2e3afdd0031996bce5c9ee7cf2680be3adeb06e4)), closes [#1581](https://github.com/device-management-toolkit/rpc-go/issues/1581)
* rotate the AMT password when a profile step gets a 401 ([#1709](https://github.com/device-management-toolkit/rpc-go/issues/1709)) ([8a81217](https://github.com/device-management-toolkit/rpc-go/commit/8a81217cffc03fd60da65308008bbe9e7d226199)), closes [#1581](https://github.com/device-management-toolkit/rpc-go/issues/1581)
* **rps:** copilot fix, avoid immediate reset after payload+channel-close ([fbcf8e0](https://github.com/device-management-toolkit/rpc-go/commit/fbcf8e0c5417936e7e610f532499122d4a5a5773))
* **rps:** copilot fix, send APF close sentinel with bounded wait ([c369418](https://github.com/device-management-toolkit/rpc-go/commit/c36941812be795e206e1d673a9ae1366b1987a41))
* **rps:** keep LME HECI handle open between requests ([b127efe](https://github.com/device-management-toolkit/rpc-go/commit/b127efe3252c7983723ab7c69f1e7a307a3b4d5c))
* **rps:** reject requests from retired TLS sessions ([2efe5da](https://github.com/device-management-toolkit/rpc-go/commit/2efe5da9bed4bd7a94a534d1bf70d80adc8b5b24))
* shorten CLI credential warning to a single line ([#1649](https://github.com/device-management-toolkit/rpc-go/issues/1649)) ([92b2b76](https://github.com/device-management-toolkit/rpc-go/commit/92b2b7658237fefe99de3a5f7cdde7a5c846cee1))
* show concise sync results instead of full device details ([#1635](https://github.com/device-management-toolkit/rpc-go/issues/1635)) ([820666d](https://github.com/device-management-toolkit/rpc-go/commit/820666d6f8ca28e3db6c7364a323c48b8c242ce9)), closes [#1633](https://github.com/device-management-toolkit/rpc-go/issues/1633)
* show info and offer sudo when sync lacks root access ([#1601](https://github.com/device-management-toolkit/rpc-go/issues/1601)) ([a894759](https://github.com/device-management-toolkit/rpc-go/commit/a8947593c6a9b108067e2830b1aa5c2327896625))
* skip AMT password prompt for local CCM deactivation ([#1345](https://github.com/device-management-toolkit/rpc-go/issues/1345)) ([5c44be5](https://github.com/device-management-toolkit/rpc-go/commit/5c44be5ad97834583a528502db35390e2e6cac89))
* skip WiFi configuration on devices without WiFi hardware ([#1277](https://github.com/device-management-toolkit/rpc-go/issues/1277)) ([c5e7caa](https://github.com/device-management-toolkit/rpc-go/commit/c5e7caa0608e6c826d9174db1e9e8e5c2165076a))
* skip wired configuration on devices without a wired NIC ([#1675](https://github.com/device-management-toolkit/rpc-go/issues/1675)) ([3324817](https://github.com/device-management-toolkit/rpc-go/commit/3324817b7ddd6c0ebc09c5552505cf9de8f947d7))
* unify amtinfo warning styling ([#1643](https://github.com/device-management-toolkit/rpc-go/issues/1643)) ([b8d2371](https://github.com/device-management-toolkit/rpc-go/commit/b8d2371520b204d8524bc4687fef43b7ad855a47)), closes [#1638](https://github.com/device-management-toolkit/rpc-go/issues/1638)
* Update fuzz tests to avoid panic supress with recoverPanic ([32b91da](https://github.com/device-management-toolkit/rpc-go/commit/32b91da5760aeb1e531f92c9c614ad22b16e2137))
* validate rpc-go v3 C# sample shared-library workflow ([#1467](https://github.com/device-management-toolkit/rpc-go/issues/1467)) ([b3ab924](https://github.com/device-management-toolkit/rpc-go/commit/b3ab92470af1ef84e4fbd17740a912b13f2c5860))
* verify the server reply before reporting a device sync ([#1678](https://github.com/device-management-toolkit/rpc-go/issues/1678)) ([6efc968](https://github.com/device-management-toolkit/rpc-go/commit/6efc9689fc8998c344a24fa8cdb3d6b4c1c241b1)), closes [device-management-toolkit/console#1299](https://github.com/device-management-toolkit/console/issues/1299)


### Features

* add cira to orchestrator ([b796a54](https://github.com/device-management-toolkit/rpc-go/commit/b796a54b585739407586935d5d09265d468c891a))
* add console device registration for local profile activation ([#1231](https://github.com/device-management-toolkit/rpc-go/issues/1231)) ([1ea6567](https://github.com/device-management-toolkit/rpc-go/commit/1ea656748a6e2bcb4232b6365d80e5426232409e))
* add device registration during activate and cleanup during deactivate ([#1204](https://github.com/device-management-toolkit/rpc-go/issues/1204)) ([d6fa414](https://github.com/device-management-toolkit/rpc-go/commit/d6fa41459748b07da409df7002cc11a52895e021))
* add discovery timestamps to deviceInfo ([#1441](https://github.com/device-management-toolkit/rpc-go/issues/1441)) ([777c380](https://github.com/device-management-toolkit/rpc-go/commit/777c3806faddc4160c61e8b75fd37ba5e7145174)), closes [#1394](https://github.com/device-management-toolkit/rpc-go/issues/1394)
* add public pkg/deactivate API ([#1583](https://github.com/device-management-toolkit/rpc-go/issues/1583)) ([ad078b9](https://github.com/device-management-toolkit/rpc-go/commit/ad078b9f2ac4fa37e7aacc80f80d7a967fa0861d))
* add public pkg/version API for version info ([d8d9667](https://github.com/device-management-toolkit/rpc-go/commit/d8d96679ea36737070b25f8af8fee8ce65e227b9))
* Add remote RPS support to configure sync-clock ([#1562](https://github.com/device-management-toolkit/rpc-go/issues/1562)) ([f8a6f5c](https://github.com/device-management-toolkit/rpc-go/commit/f8a6f5c00f2730ef7153366d5f7a6cd23252f07f)), closes [#1561](https://github.com/device-management-toolkit/rpc-go/issues/1561) [device-management-toolkit/rps#2905](https://github.com/device-management-toolkit/rps/issues/2905)
* add status command for pre and post activation checks ([#1630](https://github.com/device-management-toolkit/rpc-go/issues/1630)) ([3e8b18d](https://github.com/device-management-toolkit/rpc-go/commit/3e8b18d8b24051f4f6a5319e8dad3c33d718d5a0))
* adds lipgloss to cli output ([71ccd8c](https://github.com/device-management-toolkit/rpc-go/commit/71ccd8cb54ee23e724219792858287535ad9e81b))
* allow elevation prompt non-admin terminal ([398efb4](https://github.com/device-management-toolkit/rpc-go/commit/398efb4ee2daf85b3dbc7a49bae613828515f023))
* auto-register device on 404 and sync on activation lifecycle ([#1369](https://github.com/device-management-toolkit/rpc-go/issues/1369)) ([8909e5d](https://github.com/device-management-toolkit/rpc-go/commit/8909e5dbbba24be5872e742ffec216d90a3bcd0a))
* **cli:** add --discover and --register as aliases for amtinfo --sync ([#1448](https://github.com/device-management-toolkit/rpc-go/issues/1448)) ([e8267f3](https://github.com/device-management-toolkit/rpc-go/commit/e8267f3615d3eba5c9db6ad2b7786cd262713daf)), closes [#1406](https://github.com/device-management-toolkit/rpc-go/issues/1406)
* **cli:** enable TLS tunnel by default ([#1674](https://github.com/device-management-toolkit/rpc-go/issues/1674)) ([0c1b2a2](https://github.com/device-management-toolkit/rpc-go/commit/0c1b2a225a38ccbc6a46f4a5474e2ff97371be37)), closes [#1400](https://github.com/device-management-toolkit/rpc-go/issues/1400)
* detect LMS availability and report to console ([#1290](https://github.com/device-management-toolkit/rpc-go/issues/1290)) ([e6da61f](https://github.com/device-management-toolkit/rpc-go/commit/e6da61fc8c658b404d8682fe68ca0de2bfca15ed)), closes [#1246](https://github.com/device-management-toolkit/rpc-go/issues/1246)
* Enabled ODCA verification for rpc-go activation ([cab9e79](https://github.com/device-management-toolkit/rpc-go/commit/cab9e7979f80b4ba42425a1514148a44f8b0bb88))
* enables tls tunnel for v3 ([3fe6aac](https://github.com/device-management-toolkit/rpc-go/commit/3fe6aac00163340daf9f1b4f17984341cd2758b6))
* enhance version command with more info for debug ([04df712](https://github.com/device-management-toolkit/rpc-go/commit/04df712686e8413f397908a5f55589dd686b8330))
* expand deviceInfo with discovery fields ([#1341](https://github.com/device-management-toolkit/rpc-go/issues/1341)) ([24170fc](https://github.com/device-management-toolkit/rpc-go/commit/24170fc4e584702510280315b130a76cb0b1aa05)), closes [#1340](https://github.com/device-management-toolkit/rpc-go/issues/1340)
* Implement diag bundle command ([#1547](https://github.com/device-management-toolkit/rpc-go/issues/1547)) ([8b1f5ff](https://github.com/device-management-toolkit/rpc-go/commit/8b1f5ffd7a06851be676ffe7c51a73b3a70a9b0b)), closes [#1544](https://github.com/device-management-toolkit/rpc-go/issues/1544)
* include discovered flag in device sync payloads ([#1397](https://github.com/device-management-toolkit/rpc-go/issues/1397)) ([cf35329](https://github.com/device-management-toolkit/rpc-go/commit/cf353295882a0483ee6eecbce1957e4e38c8655e))
* include isElevated and heciAvailable in device sync payload ([#1614](https://github.com/device-management-toolkit/rpc-go/issues/1614)) ([8b5f38a](https://github.com/device-management-toolkit/rpc-go/commit/8b5f38a2d5486e67da6adf2125347cbbe2246e31)), closes [#1613](https://github.com/device-management-toolkit/rpc-go/issues/1613)
* **internal:** forward tenant header and fix deactivation sync ([#1533](https://github.com/device-management-toolkit/rpc-go/issues/1533)) ([8daa112](https://github.com/device-management-toolkit/rpc-go/commit/8daa112c0992ba6cff2377f5214c83a6d94788da))
* **internal:** include OEM serial number in amtinfo ([#1681](https://github.com/device-management-toolkit/rpc-go/issues/1681)) ([bc47a52](https://github.com/device-management-toolkit/rpc-go/commit/bc47a529a453b8c1dfd667112b99991f60506867)), closes [device-management-toolkit/deployment#729](https://github.com/device-management-toolkit/deployment/issues/729)
* **internal:** show Intel TEP status in amtinfo ([#1661](https://github.com/device-management-toolkit/rpc-go/issues/1661)) ([d15af0e](https://github.com/device-management-toolkit/rpc-go/commit/d15af0e57027c9d0377318dee204dff3c82784f8))
* return not supported error when running cira diag cmd on unsupported platform ([4340900](https://github.com/device-management-toolkit/rpc-go/commit/4340900fd8522fc717258ca3dda2ba6fdf505db6)), closes [#1183](https://github.com/device-management-toolkit/rpc-go/issues/1183)
* **rps:** report AMT crypto capabilities to RPS ([#1615](https://github.com/device-management-toolkit/rpc-go/issues/1615)) ([14b3cbc](https://github.com/device-management-toolkit/rpc-go/commit/14b3cbcc9d3d227abeb6a5123e1117a2fa322496))
* send additional device export fields as required for device export ([#1529](https://github.com/device-management-toolkit/rpc-go/issues/1529)) ([752595b](https://github.com/device-management-toolkit/rpc-go/commit/752595b1a2a5a0cd472baa32dcdfbd9ded154035)), closes [#1513](https://github.com/device-management-toolkit/rpc-go/issues/1513)
* show proxy configuration in amtinfo ([#1261](https://github.com/device-management-toolkit/rpc-go/issues/1261)) ([4889234](https://github.com/device-management-toolkit/rpc-go/commit/488923439343f1e551021b5db3105f145d73c631)), closes [#1245](https://github.com/device-management-toolkit/rpc-go/issues/1245)
* SMBIOS UUID fallback for non-vPro device sync ([#1356](https://github.com/device-management-toolkit/rpc-go/issues/1356)) ([7f692f7](https://github.com/device-management-toolkit/rpc-go/commit/7f692f74f8ee6777918611baeb596c067f801848)), closes [#1355](https://github.com/device-management-toolkit/rpc-go/issues/1355)
* **utils:** support non-AMT device discovery on macOS ([#1585](https://github.com/device-management-toolkit/rpc-go/issues/1585)) ([01362c2](https://github.com/device-management-toolkit/rpc-go/commit/01362c2008eca284f7232c467bdca98f57a237cf)), closes [#1355](https://github.com/device-management-toolkit/rpc-go/issues/1355)
* warn when credentials are passed via CLI flags for remaining flags ([#1543](https://github.com/device-management-toolkit/rpc-go/issues/1543)) ([7303adf](https://github.com/device-management-toolkit/rpc-go/commit/7303adff4700435a97df4c9467deb2875c324b39))
* warn when credentials passed via CLI flags ([#1472](https://github.com/device-management-toolkit/rpc-go/issues/1472)) ([9f373ea](https://github.com/device-management-toolkit/rpc-go/commit/9f373eab183cce39c79817167c89f1911697eec4))


### Performance Improvements

* **lms:** port session-aware TLS streaming to RPC 3.x ([28d6d3e](https://github.com/device-management-toolkit/rpc-go/commit/28d6d3e0ecb57d5a3fee117814b0a595add7a362))


### BREAKING CHANGES

* see migration-guide.md for the command and flag syntax overhaul, profile/config realignment,
and the new restful profile activation flow.

# [3.0.0-beta.89](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.88...v3.0.0-beta.89) (2026-11-30)


### Bug Fixes

* **internal:** send required settings in configure synchostname ([#1715](https://github.com/device-management-toolkit/rpc-go/issues/1715)) ([42e42be](https://github.com/device-management-toolkit/rpc-go/commit/42e42be4e4b93f3aca713b50425bb57817081989))

# [3.0.0-beta.88](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.87...v3.0.0-beta.88) (2026-11-30)


### Bug Fixes

* return an error when CIRA finds fewer than two policies ([#1717](https://github.com/device-management-toolkit/rpc-go/issues/1717)) ([2e3afdd](https://github.com/device-management-toolkit/rpc-go/commit/2e3afdd0031996bce5c9ee7cf2680be3adeb06e4)), closes [#1581](https://github.com/device-management-toolkit/rpc-go/issues/1581)

# [3.0.0-beta.87](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.86...v3.0.0-beta.87) (2026-11-25)


### Bug Fixes

* **rps:** reject requests from retired TLS sessions ([2efe5da](https://github.com/device-management-toolkit/rpc-go/commit/2efe5da9bed4bd7a94a534d1bf70d80adc8b5b24))


### Performance Improvements

* **lms:** port session-aware TLS streaming to RPC 3.x ([28d6d3e](https://github.com/device-management-toolkit/rpc-go/commit/28d6d3e0ecb57d5a3fee117814b0a595add7a362))

# [3.0.0-beta.86](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.85...v3.0.0-beta.86) (2026-11-17)


### Bug Fixes

* skip wired configuration on devices without a wired NIC ([#1675](https://github.com/device-management-toolkit/rpc-go/issues/1675)) ([3324817](https://github.com/device-management-toolkit/rpc-go/commit/3324817b7ddd6c0ebc09c5552505cf9de8f947d7))

# [3.0.0-beta.85](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.84...v3.0.0-beta.85) (2026-11-17)


### Features

* **cli:** enable TLS tunnel by default ([#1674](https://github.com/device-management-toolkit/rpc-go/issues/1674)) ([0c1b2a2](https://github.com/device-management-toolkit/rpc-go/commit/0c1b2a225a38ccbc6a46f4a5474e2ff97371be37)), closes [#1400](https://github.com/device-management-toolkit/rpc-go/issues/1400)

# [3.0.0-beta.84](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.83...v3.0.0-beta.84) (2026-11-16)


### Bug Fixes

* **internal:** report an unset UPID OEM ID as Not Set ([#1718](https://github.com/device-management-toolkit/rpc-go/issues/1718)) ([1cb73f3](https://github.com/device-management-toolkit/rpc-go/commit/1cb73f373d71ab6a2da3a6eaa92f245162bb0e66)), closes [device-management-toolkit/deployment#729](https://github.com/device-management-toolkit/deployment/issues/729)

# [3.0.0-beta.83](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.82...v3.0.0-beta.83) (2026-11-16)


### Features

* **internal:** include OEM serial number in amtinfo ([#1681](https://github.com/device-management-toolkit/rpc-go/issues/1681)) ([bc47a52](https://github.com/device-management-toolkit/rpc-go/commit/bc47a529a453b8c1dfd667112b99991f60506867)), closes [device-management-toolkit/deployment#729](https://github.com/device-management-toolkit/deployment/issues/729)

# [3.0.0-beta.82](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.81...v3.0.0-beta.82) (2026-11-16)


### Bug Fixes

* rotate the AMT password when a profile step gets a 401 ([#1709](https://github.com/device-management-toolkit/rpc-go/issues/1709)) ([8a81217](https://github.com/device-management-toolkit/rpc-go/commit/8a81217cffc03fd60da65308008bbe9e7d226199)), closes [#1581](https://github.com/device-management-toolkit/rpc-go/issues/1581)

# [3.0.0-beta.81](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.80...v3.0.0-beta.81) (2026-11-09)


### Bug Fixes

* verify the server reply before reporting a device sync ([#1678](https://github.com/device-management-toolkit/rpc-go/issues/1678)) ([6efc968](https://github.com/device-management-toolkit/rpc-go/commit/6efc9689fc8998c344a24fa8cdb3d6b4c1c241b1)), closes [device-management-toolkit/console#1299](https://github.com/device-management-toolkit/console/issues/1299)

# [3.0.0-beta.80](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.79...v3.0.0-beta.80) (2026-11-05)


### Features

* add status command for pre and post activation checks ([#1630](https://github.com/device-management-toolkit/rpc-go/issues/1630)) ([3e8b18d](https://github.com/device-management-toolkit/rpc-go/commit/3e8b18d8b24051f4f6a5319e8dad3c33d718d5a0))

# [3.0.0-beta.79](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.78...v3.0.0-beta.79) (2026-11-04)


### Bug Fixes

* close idle WSMAN connections on client Close ([#1670](https://github.com/device-management-toolkit/rpc-go/issues/1670)) ([5200bbf](https://github.com/device-management-toolkit/rpc-go/commit/5200bbf414b22855cef4dead78abbf2a81208b6c)), closes [#1581](https://github.com/device-management-toolkit/rpc-go/issues/1581)

# [3.0.0-beta.78](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.77...v3.0.0-beta.78) (2026-11-04)


### Bug Fixes

* detect WiFi hardware on wireless-only devices ([#1669](https://github.com/device-management-toolkit/rpc-go/issues/1669)) ([77dae52](https://github.com/device-management-toolkit/rpc-go/commit/77dae52530a78644fe5d032ea928956f1d09a2ad))

# [3.0.0-beta.77](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.76...v3.0.0-beta.77) (2026-11-02)


### Bug Fixes

* unify amtinfo warning styling ([#1643](https://github.com/device-management-toolkit/rpc-go/issues/1643)) ([b8d2371](https://github.com/device-management-toolkit/rpc-go/commit/b8d2371520b204d8524bc4687fef43b7ad855a47)), closes [#1638](https://github.com/device-management-toolkit/rpc-go/issues/1638)

# [3.0.0-beta.76](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.75...v3.0.0-beta.76) (2026-10-27)


### Features

* **internal:** show Intel TEP status in amtinfo ([#1661](https://github.com/device-management-toolkit/rpc-go/issues/1661)) ([d15af0e](https://github.com/device-management-toolkit/rpc-go/commit/d15af0e57027c9d0377318dee204dff3c82784f8))

# [3.0.0-beta.75](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.74...v3.0.0-beta.75) (2026-10-26)


### Bug Fixes

* **internal:** keep amtinfo output free of log lines ([#1657](https://github.com/device-management-toolkit/rpc-go/issues/1657)) ([4a82ac8](https://github.com/device-management-toolkit/rpc-go/commit/4a82ac8ddb729268ba973c8af2f4d27a9e58a944))

# [3.0.0-beta.74](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.73...v3.0.0-beta.74) (2026-10-26)


### Bug Fixes

* **local:** report AMT cert errors instead of falling back to HECI ([#1654](https://github.com/device-management-toolkit/rpc-go/issues/1654)) ([364ff4c](https://github.com/device-management-toolkit/rpc-go/commit/364ff4c7343728fdec1dc7654be1ffd0f4855eac))

# [3.0.0-beta.73](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.72...v3.0.0-beta.73) (2026-10-26)

# [3.0.0-beta.72](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.71...v3.0.0-beta.72) (2026-10-26)


### Bug Fixes

* ensure bounds correctly checked for box output ([#1631](https://github.com/device-management-toolkit/rpc-go/issues/1631)) ([a000b8a](https://github.com/device-management-toolkit/rpc-go/commit/a000b8a3d6309ddf833076d754e36878ceefd75e))

# [3.0.0-beta.71](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.70...v3.0.0-beta.71) (2026-10-26)


### Bug Fixes

* shorten CLI credential warning to a single line ([#1649](https://github.com/device-management-toolkit/rpc-go/issues/1649)) ([92b2b76](https://github.com/device-management-toolkit/rpc-go/commit/92b2b7658237fefe99de3a5f7cdde7a5c846cee1))

# [3.0.0-beta.70](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.69...v3.0.0-beta.70) (2026-10-26)


### Bug Fixes

* show concise sync results instead of full device details ([#1635](https://github.com/device-management-toolkit/rpc-go/issues/1635)) ([820666d](https://github.com/device-management-toolkit/rpc-go/commit/820666d6f8ca28e3db6c7364a323c48b8c242ce9)), closes [#1633](https://github.com/device-management-toolkit/rpc-go/issues/1633)

# [3.0.0-beta.69](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.68...v3.0.0-beta.69) (2026-10-23)


### Bug Fixes

* show info and offer sudo when sync lacks root access ([#1601](https://github.com/device-management-toolkit/rpc-go/issues/1601)) ([a894759](https://github.com/device-management-toolkit/rpc-go/commit/a8947593c6a9b108067e2830b1aa5c2327896625))

# [3.0.0-beta.68](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.67...v3.0.0-beta.68) (2026-10-16)


### Bug Fixes

* report sync success and failure clearly ([#1622](https://github.com/device-management-toolkit/rpc-go/issues/1622)) ([3e36039](https://github.com/device-management-toolkit/rpc-go/commit/3e360396c004ab2712f3181aef29f695a60933b8)), closes [#1621](https://github.com/device-management-toolkit/rpc-go/issues/1621)

# [3.0.0-beta.67](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.66...v3.0.0-beta.67) (2026-10-16)


### Features

* include isElevated and heciAvailable in device sync payload ([#1614](https://github.com/device-management-toolkit/rpc-go/issues/1614)) ([8b5f38a](https://github.com/device-management-toolkit/rpc-go/commit/8b5f38a2d5486e67da6adf2125347cbbe2246e31)), closes [#1613](https://github.com/device-management-toolkit/rpc-go/issues/1613)

# [3.0.0-beta.66](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.65...v3.0.0-beta.66) (2026-10-16)


### Features

* Implement diag bundle command ([#1547](https://github.com/device-management-toolkit/rpc-go/issues/1547)) ([8b1f5ff](https://github.com/device-management-toolkit/rpc-go/commit/8b1f5ffd7a06851be676ffe7c51a73b3a70a9b0b)), closes [#1544](https://github.com/device-management-toolkit/rpc-go/issues/1544)

# [3.0.0-beta.65](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.64...v3.0.0-beta.65) (2026-10-15)


### Features

* Add remote RPS support to configure sync-clock ([#1562](https://github.com/device-management-toolkit/rpc-go/issues/1562)) ([f8a6f5c](https://github.com/device-management-toolkit/rpc-go/commit/f8a6f5c00f2730ef7153366d5f7a6cd23252f07f)), closes [#1561](https://github.com/device-management-toolkit/rpc-go/issues/1561) [device-management-toolkit/rps#2905](https://github.com/device-management-toolkit/rps/issues/2905)

# [3.0.0-beta.64](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.63...v3.0.0-beta.64) (2026-10-15)


### Features

* **rps:** report AMT crypto capabilities to RPS ([#1615](https://github.com/device-management-toolkit/rpc-go/issues/1615)) ([14b3cbc](https://github.com/device-management-toolkit/rpc-go/commit/14b3cbcc9d3d227abeb6a5123e1117a2fa322496))

# [3.0.0-beta.63](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.62...v3.0.0-beta.63) (2026-10-12)


### Features

* add public pkg/deactivate API ([#1583](https://github.com/device-management-toolkit/rpc-go/issues/1583)) ([ad078b9](https://github.com/device-management-toolkit/rpc-go/commit/ad078b9f2ac4fa37e7aacc80f80d7a967fa0861d))

# [3.0.0-beta.62](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.61...v3.0.0-beta.62) (2026-10-12)


### Features

* **utils:** support non-AMT device discovery on macOS ([#1585](https://github.com/device-management-toolkit/rpc-go/issues/1585)) ([01362c2](https://github.com/device-management-toolkit/rpc-go/commit/01362c2008eca284f7232c467bdca98f57a237cf)), closes [#1355](https://github.com/device-management-toolkit/rpc-go/issues/1355)

# [3.0.0-beta.61](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.60...v3.0.0-beta.61) (2026-09-25)


### Bug Fixes

* **cli:** let environment variables override config.yaml values ([#1574](https://github.com/device-management-toolkit/rpc-go/issues/1574)) ([eb4276e](https://github.com/device-management-toolkit/rpc-go/commit/eb4276e5e52f2f9afde1315fb6c341ab9697d5ad))

# [3.0.0-beta.60](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.59...v3.0.0-beta.60) (2026-09-24)

# [3.0.0-beta.60](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.59...v3.0.0-beta.60) (2026-09-24)

# [3.0.0-beta.59](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.58...v3.0.0-beta.59) (2026-09-21)

# [3.0.0-beta.58](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.57...v3.0.0-beta.58) (2026-09-16)


### Bug Fixes

* collect UPID and cert hashes during post-activation sync ([#1555](https://github.com/device-management-toolkit/rpc-go/issues/1555)) ([0ea20c5](https://github.com/device-management-toolkit/rpc-go/commit/0ea20c569e1e96300479d263ab05bc04c8b700af)), closes [#1549](https://github.com/device-management-toolkit/rpc-go/issues/1549)

# [3.0.0-beta.57](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.56...v3.0.0-beta.57) (2026-09-16)


### Features

* **internal:** forward tenant header and fix deactivation sync ([#1533](https://github.com/device-management-toolkit/rpc-go/issues/1533)) ([8daa112](https://github.com/device-management-toolkit/rpc-go/commit/8daa112c0992ba6cff2377f5214c83a6d94788da))

# [3.0.0-beta.56](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.55...v3.0.0-beta.56) (2026-09-16)


### Features

* warn when credentials are passed via CLI flags for remaining flags ([#1543](https://github.com/device-management-toolkit/rpc-go/issues/1543)) ([7303adf](https://github.com/device-management-toolkit/rpc-go/commit/7303adff4700435a97df4c9467deb2875c324b39))

# [3.0.0-beta.55](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.54...v3.0.0-beta.55) (2026-09-14)


### Bug Fixes

* Add the support on the connection to /dev/mei1 to /dev/mei0 ([3b77c9c](https://github.com/device-management-toolkit/rpc-go/commit/3b77c9c3cc8f4df95a77b395efeebe29ffe36a6a))
* Instead of hardcode to /dev/mei0 update to support /dev/mei1 to /dev/mei3 ([9f85db7](https://github.com/device-management-toolkit/rpc-go/commit/9f85db7d48a05b295fcdcf279568b2367240e7e4))

# [3.0.0-beta.54](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.53...v3.0.0-beta.54) (2026-09-11)


### Features

* send additional device export fields as required for device export ([#1529](https://github.com/device-management-toolkit/rpc-go/issues/1529)) ([752595b](https://github.com/device-management-toolkit/rpc-go/commit/752595b1a2a5a0cd472baa32dcdfbd9ded154035)), closes [#1513](https://github.com/device-management-toolkit/rpc-go/issues/1513)

# [3.0.0-beta.53](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.52...v3.0.0-beta.53) (2026-09-01)

# [3.0.0-beta.52](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.51...v3.0.0-beta.52) (2026-08-31)


### Bug Fixes

* pass all passwords via environment variables ([#1474](https://github.com/device-management-toolkit/rpc-go/issues/1474)) ([da05083](https://github.com/device-management-toolkit/rpc-go/commit/da050833f25a495152ac5c0a26395e6374d5abba))

# [3.0.0-beta.51](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.50...v3.0.0-beta.51) (2026-08-26)

# [3.0.0-beta.50](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.49...v3.0.0-beta.50) (2026-08-20)


### Bug Fixes

* validate rpc-go v3 C# sample shared-library workflow ([#1467](https://github.com/device-management-toolkit/rpc-go/issues/1467)) ([b3ab924](https://github.com/device-management-toolkit/rpc-go/commit/b3ab92470af1ef84e4fbd17740a912b13f2c5860))

# [3.0.0-beta.49](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.48...v3.0.0-beta.49) (2026-08-17)


### Bug Fixes

* **internal:** correct orchestrator CIRA flag names for configure subprocess ([#1486](https://github.com/device-management-toolkit/rpc-go/issues/1486)) ([ec3b1af](https://github.com/device-management-toolkit/rpc-go/commit/ec3b1afa1d3365fb8151a722c67fb974ab91cacd))

# [3.0.0-beta.48](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.47...v3.0.0-beta.48) (2026-08-11)


### Features

* warn when credentials passed via CLI flags ([#1472](https://github.com/device-management-toolkit/rpc-go/issues/1472)) ([9f373ea](https://github.com/device-management-toolkit/rpc-go/commit/9f373eab183cce39c79817167c89f1911697eec4))

# [3.0.0-beta.47](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.46...v3.0.0-beta.47) (2026-08-10)


### Bug Fixes

* **local:** local LMS/LME transport reliability and log noise ([#1466](https://github.com/device-management-toolkit/rpc-go/issues/1466)) ([07aa0f4](https://github.com/device-management-toolkit/rpc-go/commit/07aa0f4ee2a153dca1181e28fc78a2385aac5414))

# [3.0.0-beta.46](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.45...v3.0.0-beta.46) (2026-08-10)


### Bug Fixes

* **internal:** profile orchestration robustness (subprocess model) ([#1464](https://github.com/device-management-toolkit/rpc-go/issues/1464)) ([1f8ddd2](https://github.com/device-management-toolkit/rpc-go/commit/1f8ddd29afde42b0c65b3227b9d6cb5794cd4303))

# [3.0.0-beta.45](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.44...v3.0.0-beta.45) (2026-08-10)


### Bug Fixes

* local activation/deactivation reports the correct outcome ([#1463](https://github.com/device-management-toolkit/rpc-go/issues/1463)) ([d8afbf0](https://github.com/device-management-toolkit/rpc-go/commit/d8afbf0a99ba8ba1f3802a09087e5e0a0e22ea15))

# [3.0.0-beta.44](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.43...v3.0.0-beta.44) (2026-08-10)


### Bug Fixes

* **internal:** honor firmware status on deactivate and stop-config ([#1462](https://github.com/device-management-toolkit/rpc-go/issues/1462)) ([fd064c3](https://github.com/device-management-toolkit/rpc-go/commit/fd064c3225ba71499c5500a46570e137c610e239))

# [3.0.0-beta.43](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.42...v3.0.0-beta.43) (2026-07-28)

# [3.0.0-beta.42](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.41...v3.0.0-beta.42) (2026-07-20)


### Bug Fixes

* **lme:** add to WaitGroup before sending CHANNEL_OPEN ([#1437](https://github.com/device-management-toolkit/rpc-go/issues/1437)) ([1fab4c8](https://github.com/device-management-toolkit/rpc-go/commit/1fab4c8e4b1ef2c596ce9101193c66560050eea5))

# [3.0.0-beta.41](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.40...v3.0.0-beta.41) (2026-07-20)


### Features

* **cli:** add --discover and --register as aliases for amtinfo --sync ([#1448](https://github.com/device-management-toolkit/rpc-go/issues/1448)) ([e8267f3](https://github.com/device-management-toolkit/rpc-go/commit/e8267f3615d3eba5c9db6ad2b7786cd262713daf)), closes [#1406](https://github.com/device-management-toolkit/rpc-go/issues/1406)

# [3.0.0-beta.40](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.39...v3.0.0-beta.40) (2026-07-20)


### Features

* add discovery timestamps to deviceInfo ([#1441](https://github.com/device-management-toolkit/rpc-go/issues/1441)) ([777c380](https://github.com/device-management-toolkit/rpc-go/commit/777c3806faddc4160c61e8b75fd37ba5e7145174)), closes [#1394](https://github.com/device-management-toolkit/rpc-go/issues/1394)

# [3.0.0-beta.39](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.38...v3.0.0-beta.39) (2026-06-25)


### Features

* include discovered flag in device sync payloads ([#1397](https://github.com/device-management-toolkit/rpc-go/issues/1397)) ([cf35329](https://github.com/device-management-toolkit/rpc-go/commit/cf353295882a0483ee6eecbce1957e4e38c8655e))

# [3.0.0-beta.38](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.37...v3.0.0-beta.38) (2026-06-25)


### Features

* auto-register device on 404 and sync on activation lifecycle ([#1369](https://github.com/device-management-toolkit/rpc-go/issues/1369)) ([8909e5d](https://github.com/device-management-toolkit/rpc-go/commit/8909e5dbbba24be5872e742ffec216d90a3bcd0a))

# [3.0.0-beta.37](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.36...v3.0.0-beta.37) (2026-06-24)


### Features

* Enabled ODCA verification for rpc-go activation ([cab9e79](https://github.com/device-management-toolkit/rpc-go/commit/cab9e7979f80b4ba42425a1514148a44f8b0bb88))

# [3.0.0-beta.36](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.35...v3.0.0-beta.36) (2026-06-24)

# [3.0.0-beta.35](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.34...v3.0.0-beta.35) (2026-06-19)


### Bug Fixes

* Update fuzz tests to avoid panic supress with recoverPanic ([32b91da](https://github.com/device-management-toolkit/rpc-go/commit/32b91da5760aeb1e531f92c9c614ad22b16e2137))

# [3.0.0-beta.34](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.33...v3.0.0-beta.34) (2026-06-19)


### Bug Fixes

* copilot fix ([2d4fa93](https://github.com/device-management-toolkit/rpc-go/commit/2d4fa938c8f855bf1c199e1948fdabb6dce3ce8c))
* fix review comments ([20ff868](https://github.com/device-management-toolkit/rpc-go/commit/20ff868268196e26fb821b9ae8e9144a0158d038))
* **lme:** fall back to LME on TLS-enforced AMT when LMS is unavailable ([f1a87e3](https://github.com/device-management-toolkit/rpc-go/commit/f1a87e365fbfd6a0bfabb0d08fa0944ebe6a62cb))
* **lme:** make AMT 18.x LME activation reliable through TLS port switch ([7a279b9](https://github.com/device-management-toolkit/rpc-go/commit/7a279b940ec1eea00c62a8e77bdbb29de71d8c26))
* **lme:** stabilize persistent APF TLS tunnel and channel-close recovery ([379298e](https://github.com/device-management-toolkit/rpc-go/commit/379298ea722f57cf9b083c08fedd98826f062114))
* **rps:** copilot fix, avoid immediate reset after payload+channel-close ([fbcf8e0](https://github.com/device-management-toolkit/rpc-go/commit/fbcf8e0c5417936e7e610f532499122d4a5a5773))
* **rps:** copilot fix, send APF close sentinel with bounded wait ([c369418](https://github.com/device-management-toolkit/rpc-go/commit/c36941812be795e206e1d673a9ae1366b1987a41))
* **rps:** keep LME HECI handle open between requests ([b127efe](https://github.com/device-management-toolkit/rpc-go/commit/b127efe3252c7983723ab7c69f1e7a307a3b4d5c))

# [3.0.0-beta.33](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.32...v3.0.0-beta.33) (2026-06-18)


### Bug Fixes

* remove cleartext HTTP from localTransport.go and  engine.go ([19cdbf6](https://github.com/device-management-toolkit/rpc-go/commit/19cdbf6e333068de3048b58f75fed301321fd4fd))

# [3.0.0-beta.32](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.31...v3.0.0-beta.32) (2026-06-17)


### Features

* SMBIOS UUID fallback for non-vPro device sync ([#1356](https://github.com/device-management-toolkit/rpc-go/issues/1356)) ([7f692f7](https://github.com/device-management-toolkit/rpc-go/commit/7f692f74f8ee6777918611baeb596c067f801848)), closes [#1355](https://github.com/device-management-toolkit/rpc-go/issues/1355)

# [3.0.0-beta.31](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.30...v3.0.0-beta.31) (2026-06-17)


### Bug Fixes

* fixed copilot review comments ([1356c48](https://github.com/device-management-toolkit/rpc-go/commit/1356c485c65fd45eccfa26244d62a0751143f9df))

# [3.0.0-beta.30](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.29...v3.0.0-beta.30) (2026-06-15)


### Features

* expand deviceInfo with discovery fields ([#1341](https://github.com/device-management-toolkit/rpc-go/issues/1341)) ([24170fc](https://github.com/device-management-toolkit/rpc-go/commit/24170fc4e584702510280315b130a76cb0b1aa05)), closes [#1340](https://github.com/device-management-toolkit/rpc-go/issues/1340)

# [3.0.0-beta.29](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.28...v3.0.0-beta.29) (2026-06-04)

# [3.0.0-beta.28](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.27...v3.0.0-beta.28) (2026-06-02)


### Features

* detect LMS availability and report to console ([#1290](https://github.com/device-management-toolkit/rpc-go/issues/1290)) ([e6da61f](https://github.com/device-management-toolkit/rpc-go/commit/e6da61fc8c658b404d8682fe68ca0de2bfca15ed)), closes [#1246](https://github.com/device-management-toolkit/rpc-go/issues/1246)

# [3.0.0-beta.27](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.26...v3.0.0-beta.27) (2026-06-01)


### Bug Fixes

* skip AMT password prompt for local CCM deactivation ([#1345](https://github.com/device-management-toolkit/rpc-go/issues/1345)) ([5c44be5](https://github.com/device-management-toolkit/rpc-go/commit/5c44be5ad97834583a528502db35390e2e6cac89))

# [3.0.0-beta.26](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.25...v3.0.0-beta.26) (2026-05-20)


### Bug Fixes

* register device with TLS whenever AMT Remote TLS is on ([#1330](https://github.com/device-management-toolkit/rpc-go/issues/1330)) ([7771e1a](https://github.com/device-management-toolkit/rpc-go/commit/7771e1a1f4362bd8290457d7d4d3ce9155c3cde4))

# [3.0.0-beta.25](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.24...v3.0.0-beta.25) (2026-05-01)

# [3.0.0-beta.24](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.23...v3.0.0-beta.24) (2026-04-30)


### Features

* enables tls tunnel for v3 ([3fe6aac](https://github.com/device-management-toolkit/rpc-go/commit/3fe6aac00163340daf9f1b4f17984341cd2758b6))

# [3.0.0-beta.23](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.22...v3.0.0-beta.23) (2026-04-22)


### Bug Fixes

* ensure rps flow works with LME ([846e8d2](https://github.com/device-management-toolkit/rpc-go/commit/846e8d29fff0dc25c5acb6bcab0f5ee1e401dfa1))

# [3.0.0-beta.22](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.21...v3.0.0-beta.22) (2026-04-21)


### Features

* show proxy configuration in amtinfo ([#1261](https://github.com/device-management-toolkit/rpc-go/issues/1261)) ([4889234](https://github.com/device-management-toolkit/rpc-go/commit/488923439343f1e551021b5db3105f145d73c631)), closes [#1245](https://github.com/device-management-toolkit/rpc-go/issues/1245)

# [3.0.0-beta.21](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.20...v3.0.0-beta.21) (2026-04-20)


### Bug Fixes

* retry Host-Based Configuration on transient AMT firmware errors ([#1278](https://github.com/device-management-toolkit/rpc-go/issues/1278)) ([e2ff23d](https://github.com/device-management-toolkit/rpc-go/commit/e2ff23d5caba1a3688b66132f827ae3e7793456b))

# [3.0.0-beta.20](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.19...v3.0.0-beta.20) (2026-04-17)


### Bug Fixes

* correct handshake and channel lifecycle in local transport ([8412639](https://github.com/device-management-toolkit/rpc-go/commit/84126399f9221e423f3a317b521df3c00faf387f))

# [3.0.0-beta.19](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.18...v3.0.0-beta.19) (2026-04-16)


### Bug Fixes

* skip WiFi configuration on devices without WiFi hardware ([#1277](https://github.com/device-management-toolkit/rpc-go/issues/1277)) ([c5e7caa](https://github.com/device-management-toolkit/rpc-go/commit/c5e7caa0608e6c826d9174db1e9e8e5c2165076a))

# [3.0.0-beta.18](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.17...v3.0.0-beta.18) (2026-04-15)


### Bug Fixes

* ensure no password prompt for profile activation ([e7eb579](https://github.com/device-management-toolkit/rpc-go/commit/e7eb579d2d79fb7427cfdf3937e720e45da3be07))

# [3.0.0-beta.17](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.16...v3.0.0-beta.17) (2026-04-14)


### Features

* add public pkg/version API for version info ([d8d9667](https://github.com/device-management-toolkit/rpc-go/commit/d8d96679ea36737070b25f8af8fee8ce65e227b9))

# [3.0.0-beta.16](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.15...v3.0.0-beta.16) (2026-04-13)


### Features

* add console device registration for local profile activation ([#1231](https://github.com/device-management-toolkit/rpc-go/issues/1231)) ([1ea6567](https://github.com/device-management-toolkit/rpc-go/commit/1ea656748a6e2bcb4232b6365d80e5426232409e))

# [3.0.0-beta.15](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.14...v3.0.0-beta.15) (2026-04-08)

# [3.0.0-beta.14](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.13...v3.0.0-beta.14) (2026-04-06)


### Features

* enhance version command with more info for debug ([04df712](https://github.com/device-management-toolkit/rpc-go/commit/04df712686e8413f397908a5f55589dd686b8330))

# [3.0.0-beta.13](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.12...v3.0.0-beta.13) (2026-04-01)


### Features

* allow elevation prompt non-admin terminal ([398efb4](https://github.com/device-management-toolkit/rpc-go/commit/398efb4ee2daf85b3dbc7a49bae613828515f023))

# [3.0.0-beta.12](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.11...v3.0.0-beta.12) (2026-04-01)


### Features

* adds lipgloss to cli output ([71ccd8c](https://github.com/device-management-toolkit/rpc-go/commit/71ccd8cb54ee23e724219792858287535ad9e81b))

# [3.0.0-beta.11](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.10...v3.0.0-beta.11) (2026-03-31)


### Bug Fixes

* get change enabled no longer prevents activation ([1b66b58](https://github.com/device-management-toolkit/rpc-go/commit/1b66b588db81a48c5b9d449fea553707b87815bc))

# [3.0.0-beta.10](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.9...v3.0.0-beta.10) (2026-03-26)

# [3.0.0-beta.9](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.8...v3.0.0-beta.9) (2026-03-19)


### Features

* add device registration during activate and cleanup during deactivate ([#1204](https://github.com/device-management-toolkit/rpc-go/issues/1204)) ([d6fa414](https://github.com/device-management-toolkit/rpc-go/commit/d6fa41459748b07da409df7002cc11a52895e021))

# [3.0.0-beta.8](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.7...v3.0.0-beta.8) (2026-03-17)


### Bug Fixes

* retry AMT initialize with backoff ([#1192](https://github.com/device-management-toolkit/rpc-go/issues/1192)) ([2f535c9](https://github.com/device-management-toolkit/rpc-go/commit/2f535c938477794f3e2a4f0db1e2a0f21dadbe39))

# [3.0.0-beta.7](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.6...v3.0.0-beta.7) (2026-03-11)


### Bug Fixes

* remove outdated AMT password required text from userCert help ([#1207](https://github.com/device-management-toolkit/rpc-go/issues/1207)) ([dc5e25c](https://github.com/device-management-toolkit/rpc-go/commit/dc5e25c63ac0da75117d4543cbe7f8e82ba186d0)), closes [#1140](https://github.com/device-management-toolkit/rpc-go/issues/1140)

# [3.0.0-beta.6](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.5...v3.0.0-beta.6) (2026-03-10)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

# [3.0.0-beta.5](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.4...v3.0.0-beta.5) (2026-03-02)


### Features

* return not supported error when running cira diag cmd on unsupported platform ([4340900](https://github.com/device-management-toolkit/rpc-go/commit/4340900fd8522fc717258ca3dda2ba6fdf505db6)), closes [#1183](https://github.com/device-management-toolkit/rpc-go/issues/1183)

# [3.0.0-beta.4](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.3...v3.0.0-beta.4) (2026-02-20)


### Bug Fixes

* prevent crash when MEI driver on fresh Windows 11 install is not updated ([4c92093](https://github.com/device-management-toolkit/rpc-go/commit/4c92093b1176de379bf6e0e2ebfeb0df6aafb51d))

# [3.0.0-beta.3](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.2...v3.0.0-beta.3) (2025-12-02)


### Features

* add cira to orchestrator ([b796a54](https://github.com/device-management-toolkit/rpc-go/commit/b796a54b585739407586935d5d09265d468c891a))

# [3.0.0-beta.2](https://github.com/device-management-toolkit/rpc-go/compare/v3.0.0-beta.1...v3.0.0-beta.2) (2025-11-10)

# [3.0.0-beta.1](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v3.0.0-beta.1) (2025-11-05)


* feat!: begin 3.0 beta series ([a888af2](https://github.com/device-management-toolkit/rpc-go/commit/a888af26c2a1f98c8fa815172a34cb77fe472f8c))


### BREAKING CHANGES

* see migration-guide.md for the command and flag syntax overhaul, profile/config realignment,
and the new restful profile activation flow.

## [2.48.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v2.48.3) (2026-03-23)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

## [2.48.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v2.48.3) (2026-03-20)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

## [2.48.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v2.48.3) (2026-03-18)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

## [2.48.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v2.48.3) (2026-03-17)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

## [2.48.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v2.48.3) (2026-03-17)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

## [2.48.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v2.48.3) (2026-03-16)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

## [2.48.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v2.48.3) (2026-03-13)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

## [2.48.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.2...v2.48.3) (2026-03-10)


### Bug Fixes

* dynamic activation server dns, profile, dnssuffix ([6703303](https://github.com/device-management-toolkit/rpc-go/commit/6703303b82e8298bc838274a5ea89bfeb23903a3))

## [2.48.2](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.1...v2.48.2) (2025-07-03)


### Bug Fixes

* **deps:** update go-wsman-messages calls to use pointers for PUT ([c276a0d](https://github.com/device-management-toolkit/rpc-go/commit/c276a0d74b864898a123680f23c8c4f381cd2e90))

## [2.48.1](https://github.com/device-management-toolkit/rpc-go/compare/v2.48.0...v2.48.1) (2025-07-03)


### Reverts

* leverage kong cli for better organization of cli commands ([2386bdb](https://github.com/device-management-toolkit/rpc-go/commit/2386bdb3e04cfb1b3476c29b49c27bde5b32be09))

# [2.48.0](https://github.com/device-management-toolkit/rpc-go/compare/v2.47.3...v2.48.0) (2025-07-01)


### Features

* adds UEFIWiFiSyncEnabled is added to config for OCR ([bc4855d](https://github.com/device-management-toolkit/rpc-go/commit/bc4855d65af38a800da21afe13d69f5f06f5edfc))

## [2.47.3](https://github.com/device-management-toolkit/rpc-go/compare/v2.47.2...v2.47.3) (2025-06-17)


### Bug Fixes

* address panic when incorrect URL for RPS ([72cf72e](https://github.com/device-management-toolkit/rpc-go/commit/72cf72e59a3dccf766e2810e0680dca3cbb9c3bd))

## [2.47.2](https://github.com/device-management-toolkit/rpc-go/compare/v2.47.1...v2.47.2) (2025-06-09)


### Bug Fixes

* add seperate check to skip amt cert verification ([#858](https://github.com/device-management-toolkit/rpc-go/issues/858)) ([d5c65a9](https://github.com/device-management-toolkit/rpc-go/commit/d5c65a90f9be865ced9bb8a66fe8dd9cf4d0d02e))

## [2.47.1](https://github.com/device-management-toolkit/rpc-go/compare/v2.47.0...v2.47.1) (2025-05-16)


### Bug Fixes

* add commit for ccm SHBC ([fc184d3](https://github.com/device-management-toolkit/rpc-go/commit/fc184d32848d646579253e5262b1f1469b122602))

# [2.47.0](https://github.com/device-management-toolkit/rpc-go/compare/v2.46.1...v2.47.0) (2025-05-15)


### Features

* adds support for secure host based configuration ([4e7753e](https://github.com/device-management-toolkit/rpc-go/commit/4e7753e660f6d0efb7e37d351fbfe2aeed999422)), closes [#797](https://github.com/device-management-toolkit/rpc-go/issues/797)

## [2.46.1](https://github.com/device-management-toolkit/rpc-go/compare/v2.46.0...v2.46.1) (2025-04-09)


### Bug Fixes

* updates CCM AMT features except user consent ([53b5ade](https://github.com/device-management-toolkit/rpc-go/commit/53b5ade262e2899fa5ef0c531a9fa4fb45911fa2))

# [2.46.0](https://github.com/device-management-toolkit/rpc-go/compare/v2.45.1...v2.46.0) (2025-04-09)


### Features

* enable local cira configuration ([6d0d648](https://github.com/device-management-toolkit/rpc-go/commit/6d0d648749300c5074bc627adbef07c505f35e98))

## [2.45.1](https://github.com/device-management-toolkit/rpc-go/compare/v2.45.0...v2.45.1) (2025-03-25)


### Bug Fixes

* prevent partial unprovision in CCM (only allow in ACM) ([afb7112](https://github.com/device-management-toolkit/rpc-go/commit/afb71120d2adceba8d910041c0d66ccd1b683727))

# [2.45.0](https://github.com/device-management-toolkit/rpc-go/compare/v2.44.0...v2.45.0) (2025-03-24)


### Features

* adds support for partial unprovisioning ([a78f092](https://github.com/device-management-toolkit/rpc-go/commit/a78f0925f9f9cae182f899fd43c2c98860350589)), closes [#781](https://github.com/device-management-toolkit/rpc-go/issues/781)

# [2.44.0](https://github.com/device-management-toolkit/rpc-go/compare/v2.43.1...v2.44.0) (2025-03-19)


### Features

* add -all flag to list all amtinfo including cert hashes ([db702c0](https://github.com/device-management-toolkit/rpc-go/commit/db702c0caf9611bb674e449bb5d69f24b872757b))

## [2.43.1](https://github.com/device-management-toolkit/rpc-go/compare/v2.43.0...v2.43.1) (2025-03-11)


### Bug Fixes

* license generation ([#777](https://github.com/device-management-toolkit/rpc-go/issues/777)) ([5b914fa](https://github.com/device-management-toolkit/rpc-go/commit/5b914faf758be6d20e5bd65e55511b95b6c08caf))
* license generation ([#778](https://github.com/device-management-toolkit/rpc-go/issues/778)) ([8ba6993](https://github.com/device-management-toolkit/rpc-go/commit/8ba6993074b9629b55c845f6cd05204a9e078ce9))
* update go mod ([8a1e741](https://github.com/device-management-toolkit/rpc-go/commit/8a1e7419f905abb6520a1898a2a6e5abbb8aab8a))

# [2.43.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.8...v2.43.0) (2025-02-10)


### Features

* ccm on tls only platforms ([#745](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/745)) ([80853ee](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/80853ee033e4370590e929ba2b6bd80cf092c6f0))

## [2.42.8](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.7...v2.42.8) (2025-01-15)


### Bug Fixes

* test ci ([8c5b3dd](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/8c5b3ddec5b3c8678fba93475675081aee99d8bb)) .
* test ci ([db52045](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/db52045bc8c7de7f9c7496d88edeca5ec4491ee0))

## [2.42.7](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.6...v2.42.7) (2025-01-15)


### Bug Fixes

* Use OS DNS suffix when DNS suffix set in MEBx is empty-like ([e89fd98](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/e89fd984915f998d5dd824bea04d84999b27a847))

## [2.42.6](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.5...v2.42.6) (2024-12-16)


### Bug Fixes

* opstate on amt 11 and below ([954f3d3](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/954f3d36bdd2fa076293536758772c492034aeba))

## [2.42.5](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.4...v2.42.5) (2024-11-15)

## [2.42.4](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.3...v2.42.4) (2024-11-15)

## [2.42.3](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.2...v2.42.3) (2024-11-15)

## [2.42.2](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.1...v2.42.2) (2024-11-14)


### Bug Fixes

* activates in ccm mode now ([a50f3a0](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/a50f3a0a4aef76bec2dbe949daabf16c02a7cbb8))

## [2.42.1](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.42.0...v2.42.1) (2024-11-14)

# [2.42.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.41.0...v2.42.0) (2024-11-06)


### Features

* IsWirelessSynchronized is optional in wireless configuration ([0847817](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/0847817d4bdb53751429a957d3b619a665a4fe01))

# [2.41.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.40.1...v2.41.0) (2024-11-05).


### Features

* enable config v2 from console ([a765f4c](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/a765f4c2c279f6fcb511d48cbca8be02e2762758))

## [2.40.1](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.40.0...v2.40.1) (2024-10-31)


### Bug Fixes

* add error handling when TLS activation is enforced ([#678](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/678)) ([f538952](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/f538952de54239ba092e281a40e7dbbdb5c3029f))

# [2.40.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.39.0...v2.40.0) (2024-10-15).


### Features

* generate third party licenses zip for every release ([#665](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/665)) ([10d7724](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/10d772492318060b70834974aa3df1476946fff6))

# [2.39.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.38.0...v2.39.0) (2024-09-17)


### Features

* lib.go redirects stdout to Output ([#640](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/640)) ([8697c99](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/8697c995f28e27631d26be291d711abdec1ad86d))

# [2.38.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.37.0...v2.38.0) (2024-09-05)


### Features

* adds ccm activation using config ([abd02bc](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/abd02bcbb05b88e44378c81962f8b89bf115327a))

# [2.37.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.36.2...v2.37.0) (2024-08-07)


### Features

* prunes wired and tls configs when adding new ones ([93553d2](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/93553d244543490b6e534a520bb1f3c1dd391ad3))

## [2.36.2](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.36.1...v2.36.2) (2024-08-06).


### Bug Fixes

* **cli:** Resolve FQDN on Linux machines with short hostnames ([#600](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/600)) ([a2df614](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/a2df61462461028ce32e0270029bb54a725f66af)), closes [#189](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/189)

## [2.36.1](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.36.0...v2.36.1) (2024-07-17)


### Bug Fixes

* attempt to address false positive virus on zipped go binary artifacts on windows ([#591](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/591)) ([6957954](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/695795411e30615e4206efc8945abaa9ce2ce22d))

# [2.36.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.35.0...v2.36.0) (2024-07-15)


### Features

* **cli:** amtinfo command add amt ipaddr and osipaddr ([#560](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/560)) ([77b42aa](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/77b42aad1f7b95e546eb17640f7981933a5bf999)), closes [#467](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/467)

# [2.35.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.34.2...v2.35.0) (2024-06-20)


### Features

* enable local commands without lms ([#486](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/486)) ([8b7e7b1](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/8b7e7b1bad73aa903a1e11294e78831d07c8fb45))

## [2.34.2](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.34.1...v2.34.2) (2024-06-05)


### Bug Fixes

* resolves close call issue in go-wsman-messages ([#550](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/550)) ([af9ffdb](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/af9ffdb9e1faae44a876346b9e08e67fb88e08b4))

## [2.34.1](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.34.0...v2.34.1) (2024-05-08)


### Bug Fixes

* add delay when processing multiple wireless profiles ([#510](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/510)) ([353af73](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/353af731b6127e2ede460e31706a382774ddc871))

# [2.34.0](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.33.1...v2.34.0) (2024-05-03)


### Features

* add yaml support to local tls config ([8ecb612](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/8ecb61257d6242f9d3d9467944482df58c27bd73))

## [2.33.1](https://github.com/open-amt-cloud-toolkit/rpc-go/compare/v2.33.0...v2.33.1) (2024-04-25)


### Bug Fixes

* 8021x wifi config with preexisting root cert ([55cc329](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/55cc32939313b8709c5f4b3d86bb1cfb1dc9e79e))
* **deps:** update to fixed go-wsman-messages to support 32-bit ([#500](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/500)) ([2640a12](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/2640a129e0b999ad531883204ad9663fac7b4a00))
* return value on success in lib.go ([#499](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/499)) ([ea30d19](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/ea30d196fc51ed06501dc46b8dca09f9947037bb))
* use go-wsman-messages v2.2.4 ([e2e568f](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/e2e568fa1f57b40b943283670396a4c1987c05ff))

<a name="v2.33.0"></a>
## [v2.33.0] - 2024-04-17
### Bug Fixes
* wifi prune ([#482](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/482)) ([0e2ce20](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/0e2ce200d0f4c37d22f843cb4328d1b597b2635a))

### Features
* adds 8021x to wired configuration ([1e34d85](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/1e34d852d980fa0c243dd101ec57b6211175b9cf))

<a name="v2.32.2"></a>
## [v2.32.2] - 2024-04-10
### Bug Fixes
- read ccm password from commandline ([5a83d49](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/5a83d49aebe1b089cb8de4f33c928b2d45efa28a))

<a name="v2.32.1"></a>
## [v2.32.1] - 2024-04-08
### Bug Fixes
- changed optin all type ([47ba85f](https://github.com/open-amt-cloud-toolkit/rpc-go/commit/47ba85f30dfec6e6648c1a198e77b7fbd179eeeb))

<a name="v2.31.2"></a>
## [v2.31.2] - 2024-04-04
### Build
- **deps:** bump codecov/codecov-action from 4.1.1 to 4.2.0 ([#465](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/465)) 
- **deps:** bump golang from 0466223 to cdc86d9 ([#464](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/464))
- **deps:** bump wagoid/commitlint-github-action from 5.4.5 to 6.0.0 ([#457](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/457))
- **deps:** deps: bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.2.0 to 2.2.2 
- **deps:** bump aquasecurity/trivy-action from 0.18.0 to 0.19.0
- **deps:** bump actions/add-to-project from 0.6.1 to 1.0.0
- **deps:** bump codecov/codecov-action from 4.1.0 to 4.1.1
- **deps:** bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.1.11 to 2.2.0 ([#446](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/446))
- **deps:** bump github/codeql-action from 3.24.8 to 3.24.9 ([#448](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/448))
- **deps:** bump actions/add-to-project from 0.6.0 to 0.6.1 ([#445](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/445))
- **deps:** bump cycjimmy/semantic-release-action from 4.0.0 to 4.1.0 ([#444](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/444))
- **deps:** bump github/codeql-action from 3.24.7 to 3.24.8 ([#439](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/439))
- **deps:** bump golang from fc5e584 to 0466223 ([#438](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/438))

### Ci
- addresses permissions for trivy-scan to upload ([#447](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/447))

### Docs
- update badge links
- update badge styles

### Feat
- adds configure amtpassword local command ([#442](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/442)) 
- adds amt features configuration ([#407](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/407)) 

### Fix
- use tm2 for SetHighAccuracyTimeSynch ([#460](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/460)) 
- removes duplicate printing for -h and -help flags on maintenance commands
- configure error code
- variable names for configJson input ([#441](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/441))

### Refractor
- adds wireless and wired subcommands deprecating addwifisettings and wiredsettings ([#461](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/461)) 

<a name="v2.29.1"></a>
## [v2.29.1] - 2024-03-15
### Build
- **deps:** bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.1.10 to 2.1.11
- **deps:** bump docker/login-action from 3.0.0 to 3.1.0 

### Docs
- adds copyright headers

### Fix
- local acm activate does not prompt for password when it is in the config ([#436](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/436)) 

<a name="v2.29.0"></a>
## [v2.29.0] - 2024-03-14
### Build
- **deps:** bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.1.9 to 2.1.10

### Feat
- adds addwiredsettings local configuration command ([#422](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/422)) 

<a name="v2.28.3"></a>
## [v2.28.3] - 2024-03-13
### Fix
- XML messages are no longer escaped when using -json flag ([#429](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/429)) 

<a name="v2.28.2"></a>
## [v2.28.2] - 2024-03-13
### Build
- **deps:** bump actions/checkout from 4.1.1 to 4.1.2 ([#423](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/423)) 
- **deps:** bump github/codeql-action from 3.24.6 to 3.24.7 ([#424](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/424)) 
- **deps:** bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.1.8 to 2.1.9

### Fix
- changes amtinfo output to use stdout instead of stderr

<a name="v2.28.1"></a>
## [v2.28.1] - 2024-03-13
### Build
- **deps:** bump golang from 8e96e6c to fc5e584 ([#414](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/414))
- **deps:** bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.1.7 to 2.1.8

### Ci
- adds changelog plugin to release

### Fix
- generated binaries should not use CGO ([#426](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/426))

<a name="v2.28.0"></a>
## [v2.28.0] - 2024-03-07
### Feat
- prompts for password in local activate and configure mebx ([#415](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/415))

<a name="v2.27.4"></a>
## [v2.27.4] - 2024-03-07
### Build
- **deps:** bump golang.org/x/term from 0.17.0 to 0.18.0 ([#410](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/410))
- **deps:** bump github/stretchr/testify from 1.8.4 to 1.9.0 ([#409](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/409))

### Fix
- local acm activate properly orders certificate chain

<a name="v2.27.3"></a>
## [v2.27.3] - 2024-03-05
### Build
- **deps:** bump golang.org/x/sys from 0.17.0 to 0.18.0 ([#411](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/411))

### Fix
- typo "AMT is already enabled" ([#412](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/412))

<a name="v2.27.2"></a>
## [v2.27.2] - 2024-03-04
### Fix
- local acm activation

<a name="v2.27.1"></a>
## [v2.27.1] - 2024-03-04
### Build
- **deps:** bump aquasecurity/trivy-action from 0.17.0 to 0.18.0
- **deps:** bump github/codeql-action from 3.24.5 to 3.24.6 ([#408](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/408))

### Fix
- password read on prompt

<a name="v2.27.0"></a>
## [v2.27.0] - 2024-02-28
### Build
- **deps:** bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.1.5 to 2.1.6 
- **deps:** bump github/codeql-action from 3.24.1 to 3.24.3
- **deps:** bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.1.6 to 2.1.7
- **deps:** bump codecov/codecov-action from 4.0.1 to 4.0.2
- **deps:** bump github/codeql-action from 3.24.3 to 3.24.5
- **deps:** bump codecov/codecov-action from 4.0.2 to 4.1.0
- **deps:** bump actions/addd-to-project from 0.5.0 to 0.6.0

### Feat
- adds tls configuration with signed certificate 

<a name="v2.26.2"></a>
## [v2.26.2] - 2024-02-15
### Fix
- inject version upon release in CI ([#389](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/389))

<a name="v2.26.1"></a>
## [v2.26.1] - 2024-02-15
### Fix
- update version to v2.26.1 ([#388](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/388))

<a name="v2.26.0"></a>
## [v2.26.0] - 2024-02-14
### Build
- **gh-actions:** upgrade build flags for executable
- **deps:** bump github.com/device-management-toolkit/go-wsman-messages/v2 from 2.1.4 to 2.1.5
- **deps:** bump golang.org/x/term from 0.16.0 to 0.17.0 ([#383](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/383))
- **deps:** bump github/codeql-action from 3.24.0 to 3.24.1 

### Ci
- remove azure boards sync ([#387](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/387))

### Fix
- read AMT and SMB passwords without terminal echo unless requested ([#357](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/357))
- check error upon getting lan interface settings ([#386](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/386))

### Feat
- adds an option to sync clock locally

### Refractor
- adds unit test to tls
- migrate apf to use go-wsman-messages ([#382](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/382))

<a name="v2.25.3"></a>
## [v2.25.3] - 2024-02-09
### Build
- **deps:** update go-wsman-messages v2.1.4 ([#378](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/378))

### Fix
- test executable flows for githubrelease ([#377](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/377))

<a name="v2.25.2"></a>
## [v2.25.2] - 2024-02-09
### Build
- **deps:** bump github.com/google/uuid from 1.4.0 to 1.6.0 ([#374](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/374))
- **deps:** bump github.com/open-amt-cloud-toolkit
- **deps:** bump golang from 1.21-alpine to 1.22-alpine ([#367](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/367))

### Ci
- add executables to artifact

### Fix
- this releases rpc-go with go-wsman-messages v2.1.3 ([#376](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/376))

<a name="v2.25.1"></a>
## [v2.25.1] - 2024-02-08
### Build
- bump go-wsman-messages to v2.0 ([#360](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/360))
- **deps:** bump golang.org/x/sys from 0.16.0 to 0.17.0 ([#368](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/368))
- **deps:** bump actions/upload-artifact from 4.3.0 to 4.3.1
- **deps:** bump aquasecurity/trivy-action from 0.16.1 to 0.17.0
- **deps:** bump github/codeql-action from 3.23.2 to 3.24.0 ([#356](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/356))
- **deps:** bump codecov/codecov-action from 4.0.0 to 4.0.1
- **deps:** bump codecov/codecov-action from 3.1.6 to 4.0.0
- **deps:** bump codecov/codecov-action from 3.1.5 to 3.1.6
- **deps:** bump step-security/harden-runner from 2.6.1 to 2.7.0
- **deps:** bump github/codeql-action from 3.23.1 to 3.23.2
- **deps:** bump golang from `51a7800` to `a6a7f1f`
- **deps:** bump codecov/codecov-action from 3.1.4 to 3.1.5
- **deps:** bump golang from `fd78f2f` to `51a7800`
- **deps:** bump actions/upload-artifact from 4.2.0 to 4.3.0

### Ci
- pin version of config [@commitlint](https://github.com/commitlint)/config-conventional to 18.5

### Docs
- correct tls help example command

### Fix
- update build tasks and project version

<a name="v2.25.0"></a>
## [v2.25.0] - 2024-01-23
### Build
- **deps:** bump actions/upload-artifact from 4.1.0 to 4.2.0
- **deps:** bump github/codeql-action from 3.23.0 to 3.23.1
- **deps:** bump actions/upload-artifact from 4.0.0 to 4.1.0
- **deps:** bump golang from `4db4aac` to `fd78f2f`

### Feat
- add local self-signed tls configuration

### Refactor
- added logging for transactions for local activation
- **internal:** removes logging at trace level

<a name="v2.24.4"></a>
## [v2.24.4] - 2024-01-09
### Build
- **deps:** bump wagoid/commitlint-github-action from 5.4.4 to 5.4.5
- **deps:** bump github/codeql-action from 3.22.12 to 3.23.0
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages
- **deps:** bump golang.org/x/sys from 0.15.0 to 0.16.0
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages
- **deps:** bump aquasecurity/trivy-action from 0.16.0 to 0.16.1

### Fix
- update project version

<a name="v2.24.3"></a>
## [v2.24.3] - 2023-12-28
### Build
- **deps:** bump github/codeql-action from 3.22.11 to 3.22.12
- **deps:** bump golang from `feceecc` to `4db4aac`
- **deps:** bump golang.org/x/crypto from 0.14.0 to 0.17.0
- **deps:** bump actions/upload-artifact from 3.1.3 to 4.0.0
- **deps:** bump github/codeql-action from 2.22.10 to 3.22.11
- **deps:** bump github/codeql-action from 2.22.9 to 2.22.10
- **deps:** bump golang from `5c1cabd` to `feceecc`
- **deps:** bump aquasecurity/trivy-action from 0.15.0 to 0.16.0
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages
- **deps:** bump github/codeql-action from 2.22.8 to 2.22.9
- **deps:** bump golang from `70afe55` to `5c1cabd`

### Ci
- add trivy results to github security tab

### Fix
- makes sure uuid flag warning is only shown when the flag is used

<a name="v2.24.2"></a>
## [v2.24.2] - 2023-12-05
### Build
- **deps:** bump golang from `30a46e7` to `70afe55`
- **deps:** bump actions/setup-dotnet from 3.2.0 to 4.0.0
- **deps:** bump aquasecurity/trivy-action from 0.14.0 to 0.15.0
- **deps:** bump golang from `110b07a` to `30a46e7`

### Fix
- local activation supports .pfx

<a name="v2.24.1"></a>
## [v2.24.1] - 2023-11-29
### Fix
- project version is updated

<a name="v2.24.0"></a>
## [v2.24.0] - 2023-11-29
### Build
- **deps:** bump golang.org/x/sys from 0.14.0 to 0.15.0

### Feat
- add UUID Override flag to maintenance commands

<a name="v2.23.0"></a>
## [v2.23.0] - 2023-11-27
### Build
- **deps:** bump github/codeql-action from 2.22.7 to 2.22.8
- **deps:** bump github/codeql-action from 2.22.6 to 2.22.7
- **deps:** bump step-security/harden-runner from 2.6.0 to 2.6.1
- **deps:** bump github/codeql-action from 2.22.5 to 2.22.6
- **deps:** bump golang from `96a8a70` to `110b07a`
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages

### Feat
- support AMTEnabled flag

<a name="v2.22.0"></a>
## [v2.22.0] - 2023-11-07
### Build
- **deps:** bump aquasecurity/trivy-action from 0.13.1 to 0.14.0

### Feat
- adds report out to code analysis action

<a name="v2.21.0"></a>
## [v2.21.0] - 2023-11-06
### Build
- **deps:** bump golang.org/x/sys from 0.13.0 to 0.14.0
- **deps:** bump github.com/gorilla/websocket from 1.5.0 to 1.5.1
- **deps:** bump software.sslmate.com/src/go-pkcs12 from 0.3.0 to 0.4.0
- **deps:** bump aquasecurity/trivy-action from 0.13.0 to 0.13.1
- **deps:** bump wagoid/commitlint-github-action from 5.4.3 to 5.4.4
- **deps:** bump golang from `926f7f7` to `96a8a70`

### Feat
- support smb: urls for remote .yaml or .pfx config files

<a name="v2.20.0"></a>
## [v2.20.0] - 2023-11-01
### Feat
- add local wifi enable and profile sync

<a name="v2.19.0"></a>
## [v2.19.0] - 2023-10-30
### Build
- **deps:** bump github/codeql-action from 2.22.4 to 2.22.5
- **deps:** bump software.sslmate.com/src/go-pkcs12 from 0.2.1 to 0.3.0

### Feat
- local operations read secrets from environment

<a name="v2.18.0"></a>
## [v2.18.0] - 2023-10-26
### Build
- **deps:** bump aquasecurity/trivy-action from 0.12.0 to 0.13.0
- **deps:** bump ossf/scorecard-action from 2.3.0 to 2.3.1
- **deps:** bump github/codeql-action from 2.22.3 to 2.22.4
- **deps:** bump actions/checkout from 4.1.0 to 4.1.1
- **deps:** bump github/codeql-action from 2.22.2 to 2.22.3

### Feat
- add device info maintenance

<a name="v2.17.0"></a>
## [v2.17.0] - 2023-10-13
### Build
- **deps:** bump github/codeql-action from 2.22.1 to 2.22.2

### Feat
- add features field to message payload

<a name="v2.16.1"></a>
## [v2.16.1] - 2023-10-12
### Build
- removes jenkinsfile
- **deps:** bump golang from `a76f153` to `926f7f7`
- **deps:** bump ossf/scorecard-action from 2.2.0 to 2.3.0
- **deps:** bump github/codeql-action from 2.21.9 to 2.22.0
- **deps:** bump golang from `1c9cc94` to `a76f153`
- **deps:** bump golang.org/x/sys from 0.12.0 to 0.13.0
- **deps:** bump golang from `4bc6541` to `1c9cc94`
- **deps:** bump step-security/harden-runner from 2.5.1 to 2.6.0
- **deps:** bump github/codeql-action from 2.22.0 to 2.22.1
- **deps:** bump golang from `ec31b7f` to `4bc6541`
- **deps:** bump github/codeql-action from 2.21.8 to 2.21.9
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages ([#240](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/240))
- **deps:** bump golang from `96634e5` to `ec31b7f`

### Ci
- only release when semantic-release generates a new version
- automate publishing of docker images to dockerhub

### Fix
- update ProjectVersion to v2.16.1

<a name="v2.16.0"></a>
## [v2.16.0] - 2023-09-26
### Build
- **deps:** bump actions/checkout from 4.0.0 to 4.1.0

### Feat
- adds uuid flag to activate command

<a name="v2.15.2"></a>
## [v2.15.2] - 2023-09-20
### Build
- **deps:** bump github/codeql-action from 2.21.7 to 2.21.8
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages

### Ci
- update docker release

### Fix
- trigger ci build for release with docker

### Refactor
- amtinfo userCert password prompt ([#228](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/228))

<a name="v2.15.1"></a>
## [v2.15.1] - 2023-09-15
### Build
- **deps:** bump github/codeql-action from 2.21.6 to 2.21.7
- **deps:** bump github/codeql-action from 2.21.5 to 2.21.6

### Ci
- add semantic-release-docker plugin
- adds exec plugin for [@semantic](https://github.com/semantic)-release

### Docs
- config file names and comments

### Fix
- add prompt for password acm local deactivation
- addwifisettings validate unique priorities

### Refactor
- config file names and comments

<a name="v2.15.0"></a>
## [v2.15.0] - 2023-09-13
### Build
- **deps:** bump docker/login-action from 2.2.0 to 3.0.0
- **deps:** bump golang from `445f340` to `96634e5`
- **deps:** bump actions/upload-artifact from 3.1.2 to 3.1.3
- **deps:** bump golang.org/x/sys from 0.11.0 to 0.12.0

### Ci
- add release tag to docker image

### Docs
- update badges

### Feat
- amtinfo display user certificates

### Refactor
- **utils:** creates type for return codes and makes variable names consistent ([#212](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/212))

<a name="v2.14.2"></a>
## [v2.14.2] - 2023-09-08
### Fix
- ensure warning for CCM deactivation password flag

<a name="v2.14.1"></a>
## [v2.14.1] - 2023-09-06
### Fix
- addwifisettings - track added certs to prevent duplicates error

<a name="v2.14.0"></a>
## [v2.14.0] - 2023-09-06
### Build
- bump go-wsman-messages to v1.8.2 ([#205](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/205))
- **deps:** bump actions/checkout from 3.6.0 to 4.0.0
- **deps:** bump aquasecurity/trivy-action
- **deps:** bump go-wsman-messages to v1.8.1
- **deps:** bump cycjimmy/semantic-release-action from 3.4.2 to 4.0.0
- **deps:** bump github/codeql-action from 2.21.4 to 2.21.5
- **deps:** bump actions/checkout from 3.5.3 to 3.6.0

### Feat
- local wifi configuration

<a name="v2.13.1"></a>
## [v2.13.1] - 2023-08-16
### Build
- **deps:** bump github/codeql-action from 2.21.3 to 2.21.4
- **deps:** bump docker/login-action from 1.6.0 to 2.2.0

### Ci
- push another image with a github tag

### Fix
- update ProjectVersion to 2.13.0

<a name="v2.13.0"></a>
## [v2.13.0] - 2023-08-14
### Build
- **deps:** bump github/codeql-action from 1.1.39 to 2.21.3
- **deps:** bump step-security/harden-runner from 2.5.0 to 2.5.1
- **deps:** bump aquasecurity/trivy-action
- **deps:** bump codecov/codecov-action from 3.1.3 to 3.1.4
- **deps:** bump golang.org/x/sys from 0.10.0 to 0.11.0
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages
- **deps:** bump actions/upload-artifact from 2.3.1 to 3.1.2
- **deps:** bump golang from 1.20-alpine to 1.21-alpine
- **deps:** bump actions/checkout from 3.1.0 to 3.5.3
- **deps:** bump actions/setup-dotnet from 2.1.1 to 3.2.0
- **deps:** bump danhellem/github-actions-issue-to-work-item
- **deps:** bump wagoid/commitlint-github-action from 4.1.15 to 5.4.3
- **deps:** bump actions/add-to-project from 0.3.0 to 0.5.0
- **deps:** bump ossf/scorecard-action from 2.0.6 to 2.2.0

### Ci
- [StepSecurity] Apply security best practices
- adds release notes generator and github to semantic release

### Feat
- activate in acm using local command

### Refactor
- result codes ([#185](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/185))
- add configure command

<a name="v2.12.0"></a>
## [v2.12.0] - 2023-07-27
### Build
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages
- **deps:** bump github.com/ilyakaznacheev/cleanenv from 1.4.2 to 1.5.0

### Feat
- add local deactivation in ACM

### Refactor
- move command execution out of flags package

<a name="v2.11.1"></a>
## [v2.11.0] - 2023-07-14
### Fix
- password not set correctly for ccm activate

### Refactor
- **internal:** remove .parsed check

<a name="v2.11.0"></a>
## [v2.11.0] - 2023-07-10
### Build
- update version to v2.11.0
- **deps:** bump golang.org/x/sys from 0.9.0 to 0.10.0
- **deps:** bump github.com/open-amt-cloud-toolkit/go-wsman-messages
- **deps:** bump golang.org/x/sys from 0.8.0 to 0.9.0

### Ci
- added semantic release

### Feat
- add local CCM activate

### Fix
- allow for spaces in input parameters

### Refactor
- simplify friendly name

<a name="v2.10.0"></a>
## [v2.10.0] - 2023-06-16
### Build
- update version and changelog to v2.10.0

### Feat
- adds AMT Features to amtinfo
- support device friendly name

<a name="v2.9.1"></a>
## [v2.9.1] - 2023-06-08
### Build
- update version and changelog to v2.9.1
- **deps:** bump github.com/sirupsen/logrus from 1.9.2 to 1.9.3
- **deps:** bump github.com/stretchr/testify from 1.8.3 to 1.8.4

### Fix
- **internal:** GetOSDnsSuffixOS bug with docker desktop

<a name="v2.9.0"></a>
## [v2.9.0] - 2023-05-25
### Build
- update version and changelog for v2.9.0
- **deps:** bump github.com/stretchr/testify from 1.8.2 to 1.8.3

### Ci
- add trivy container scan

### Feat
- **cli:** addwifisettings directly without cloud interaction

### Refactor
- **internal:** move each command to its own file

### Test
- move flag tests to respective files for better organization

<a name="v2.8.0"></a>
## [v2.8.0] - 2023-05-18
### Build
- update version to 2.8.0 and changelog
- add tasks.json for vscode
- add launch.json to gitignore
- add various command templates for easy debugging in VSCode
- **deps:** bump github.com/sirupsen/logrus from 1.9.1 to 1.9.2 ([#129](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/129))
- **deps:** bump github.com/sirupsen/logrus from 1.9.0 to 1.9.1 ([#127](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/127))

### Feat
- deactivate a device in CCM from RPC

<a name="v2.7.0"></a>
## [v2.7.0] - 2023-05-04
### Build
- update version to 2.7.0, update changelogbuild: update version to 2.6.0, update changelog
- update go to 1.20
- **deps:** bump golang.org/x/sys from 0.5.0 to 0.6.0
- **deps:** bump github.com/stretchr/testify from 1.8.1 to 1.8.2
- **deps:** bump github.com/gorilla/websocket from 1.4.2 to 1.5.0
- **deps:** bump github.com/sirupsen/logrus from 1.7.0 to 1.9.0
- **deps:** bump github.com/stretchr/testify from 1.7.0 to 1.8.1
- **deps:** bump golang.org/x/sys from 0.3.0 to 0.5.0

### Ci
- add go fmt and format code
- update github runners
- adds dependabot config
- **deps:** bump codecov to 3.1.3 ([#119](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/119))

### Docs
- add discord info ([#111](https://github.com/open-amt-cloud-toolkit/rpc-go/issues/111))

### Feat
- **utils:** add -f (force) flag

### Fix
- **rps:** rpc will exit instead of hang when connection fails to rps

<a name="v2.6.0"></a>
## [v2.6.0] - 2023-02-16
### Build
- update version to 2.6.0, update changelog
- **docker:** update golang base to 1.19

### Ci
- set os to 18.04
- fix changelog job
- add ossf action

### Docs
- align format to match other repositories
- add ossf badge to readme

### Feat
- added flag tenantId
- **rps:** added proxy support

### Fix
- proper processing of command line flags

### Refactor
- adds new return codes

<a name="v2.5.0"></a>
## [v2.5.0] - 2022-12-08
### Build
- update version to 2.5.0, update changelog

### Ci
- pin .net core build
- update actions/checkout to v3, update semantic
- add azure board sync
- add project sync to rpc-go

### Feat
- **AMTtimeout:** Handle wait if AMT is not ready
- **cli:** sync hostname

### Refactor
- update log messages to be a bit more clear

<a name="v2.4.0"></a>
## [v2.4.0] - 2022-11-07

### Build
- bump to v2.4.0

### Feat
- **maintenance:** add subcommands for syncip, syncclock, and changepassword

### Fix
- channel recipient channel should not be 0
- remove extra log.error statement


<a name="v2.3.0"></a>
## v2.3.0 - 2022-10-05

### Ci
- add junit test output

### Docs
- update changelog for v2.3.0

### Feat
- add warnings for link status and dns suffix
- added admin privilege check and AMT not found error check
- **amtinfo:** display wired only when wired adapter is available
- **win:** add admin privilege check

### Fix
- **amtinfo:** shouldnt display warnings on amtinfo
- **tls:** tls configuration now completes after TLS configuration

### Refactor
- **return codes:** replace log.Fatal with log.Error replace os.Exit calls
- **return-codes:** change tag error handling to continue instead of exit
- **status:** attempt to unmarshal error message

<a name="v2.2.0"></a>
## [v2.2.0] - 2022-05-09

### Build
- **version:** bump to v2.2.00

### Ci
- add build for sample
- **docker:** ensure docker build occurs in PR checks
- **lint:** adds semantic checks to PRs

### Docs
- **changelog:** update version
- **readme:** add command for shared library build
- **readme:** remove unnecessary prerequisites

### Feat
- **build:** adds support for c-shared buildmode
- **logging:** adds support for fine grained control of log ouput

### Fix
- **heci:** adds retry for device busy

### Refactor
- **lms:** rewrite lme communication in go
- **main:** eliminate need for CGO if not buildling library

## [v2.1.0] - 2022-03-18
### Build
- **docker:** C style comments are not valid in Dockerfiles
- **version:** update version to v2.1.0

### Ci
- **jenkinsfile:** removes protex scan
- **workflow:** only uploads codecov for 20.04

### Docs
- **docker:** how to build and run using Docker

### Feat
- **activate:** prompts for password when device is activated
- **cli:** Remove ControlModeRaw from json
- **cli:** Add json flag to version command
- **log:** adds -json option to all rpc commands
- **output:** adds json output for amtinfo command

### Fix
- update password with user input

### Refactor
- **pthi:** converts amt and pthi commands to go from C

<a name="v2.0.0"></a>
## v2.0.0 - 2021-11-08
### Build
- **dockerfile:** adds license header

### Ci
- update default branch name to main for jobs
- add docker and changelog builds
- update codeql build command
- add codeql
- **jenkins:** create jenkinsfile

### Docs
- add contributing guidlines
- add license and security guidelines

### Feat
- add environment variable support
- add heartbeat support
- **hostname:** can now override hostname of device by passing -h as command line arg
- **maintenance:** add time sync for AMT
- **rpc:** initial commit

### Fix
- dns suffix and trim string outputs for commands
- **version:** add version output to cli command

### Refactor
- rename mps to rps for accurate naming
- **rpc:** organize code to be unit testable
