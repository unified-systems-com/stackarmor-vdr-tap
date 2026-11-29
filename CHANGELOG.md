# Changelog

## [0.6.0](https://github.com/unified-systems-com/stackarmor-vdr-tap/compare/v0.5.3...v0.6.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* needs TAP >= 0.6.0 and fedramp_20x_vdr >= 0.2.0; a database holding the pre-reset chain must be reloaded.

### Features

* reset to one 0001_baseline at the TAP 0.6.0 floor ([438f400](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/438f4006f39e9e8128579da73957830490caf49d))

## [0.5.3](https://github.com/unified-systems-com/stackarmor-vdr-tap/compare/v0.5.2...v0.5.3) (2026-11-25)


### Bug Fixes

* ship the history event-time migration on the tap v0.5.0 floor ([91d2581](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/91d2581745b2e9fdd3399460d07f3ed8c76e76e4))
* ship the history event-time migration on the tap v0.5.0 floor ([163d4ae](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/163d4aedf21c807bc7353384097a917840b3c2fb))
* the floor-pin test names the dependencies' 0.5.0 releases ([3bcda47](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/3bcda4766c3b083f8938eebd3e7189890fe8e6df))

## [0.5.2](https://github.com/unified-systems-com/stackarmor-vdr-tap/compare/v0.5.1...v0.5.2) (2026-11-24)


### Features

* declare event time for every model (tap v0.4.7) ([a5afb0c](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/a5afb0c5eadc51206a8d24a9b4d85ada7f01fc4a))
* declare event time for every model (tap v0.4.7) ([9e89488](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/9e89488bd0af16827baa011516b66ff219f921e3))

## [0.5.1](https://github.com/unified-systems-com/stackarmor-vdr-tap/compare/v0.5.0...v0.5.1) (2026-11-19)


### Features

* **stackarmor_vdr:** the stackarmor_html panel (cleaned HTML, per-panel features) ([4001eda](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/4001eda5d431547799a00be40e93276e79b26e45))
* **stackarmor_vdr:** the stackarmor_html panel, cleaned HTML with per-panel features ([2405588](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/240558841f5a5cde8e0d4dc4f36a99a9557f8c45))


### Bug Fixes

* **ci-record:** pin fedramp_20x_vdr v0.1.6, compliance_core v0.8.12 and computing_core v0.10.8 ([c52538c](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/c52538c12fccf6a06dda592be634cc57484d2c5b))
* **ci-record:** pin fedramp_20x_vdr v0.1.6, compliance_core v0.8.12 and computing_core v0.10.8 ([a4f56b9](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/a4f56b90a8f66a3fa69d47bc04506b40b1f057bb))


### Documentation

* Apache-2.0 licence; README on how this came about and credit to Matthew Venne and stackArmor ([c5bf7cb](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/c5bf7cb587c9095ae6e6187f8f25856ceabeec70))
* licence and README ahead of going public ([b159bb9](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/b159bb9c00b7e574e43a5372610335765b9800e5))
* new opening line and a spec for the stackarmor_html panel ([20be8a4](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/20be8a494d2e257c55deb0db17faf819b90bbf64))
* new opening line; spec for the stackarmor_html panel ([33611f4](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/33611f4a22733a18dac4a8be5fdc3baa3eef6192))
* **spec:** bleach deprecation source ([f374730](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/f374730c005cc3046f7862ae28baca1d15562be1))
* **spec:** html panel criteria implemented (17 and the browser check still open) ([0c7297f](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/0c7297fee36ebfb6691f6a67f67b69509f416930))
* **spec:** record the sanitizer decision (nh3) with the checks behind it ([93fada5](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/93fada5b68965b7584ccb0a79aaca0f9031fb784))
* **spec:** say where the bleach deprecation comes from ([3758c44](https://github.com/unified-systems-com/stackarmor-vdr-tap/commit/3758c444639d7f7ffc933a9f43bf22922eca3f26))
