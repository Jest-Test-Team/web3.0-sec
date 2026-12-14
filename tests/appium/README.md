**English** | [繁體中文](README.zh-TW.md)

# Appium tests — ChainEvidence Guard

Mobile-app tests for ChainEvidence Guard mobile surfaces (wallet runtime
attestation, custody apps) where applicable.

## Layout

```
tests/appium/
├── README.md
└── tests/
    └── wallet_attestation.spec.js
```

## Run

Requires [Node.js](https://nodejs.org/), [Appium](https://appium.io/),
and an emulator/simulator or real device.

```bash
# from tests/appium
npm install
npx wdio run wdio.conf.js   # if using WebdriverIO, or
npx mocha tests/            # if using plain Appium client
```

## Conventions

- One spec per mobile screen/flow.
- Use accessibility IDs (`accessibilityId`) where available.
- Desired capabilities come from env vars (`APPIUM_*`); never commit them.
- No real device UDIDs or credentials in the repo.
