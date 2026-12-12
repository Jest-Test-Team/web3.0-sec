// ChainEvidence Guard — Appium sample test (mobile wallet attestation).
// Adapt capabilities, selectors and flow to the actual mobile app.

const wdio = require('webdriverio');

const caps = {
  platformName: process.env.APPIUM_PLATFORM_NAME || 'Android',
  automationName: 'UiAutomator2',
  deviceName: process.env.APPIUM_DEVICE_NAME || 'emulator',
  app: process.env.APPIUM_APP_PATH,
};

describe('wallet runtime attestation', () => {
  let client;

  beforeAll(async () => {
    client = await wdio.remote({
      hostname: process.env.APPIUM_HOST || '127.0.0.1',
      port: parseInt(process.env.APPIUM_PORT || '4723', 10),
      capabilities: caps,
    });
  });

  afterAll(async () => {
    await client.deleteSession();
  });

  it('opens the attestation screen', async () => {
    // Adjust selector to the real app once it exists.
    const btn = await client.$('~AttestWallet');
    await btn.waitForExist({ timeout: 10000 });
    await expect(await btn.isDisplayed()).toBe(true);
  });
});
