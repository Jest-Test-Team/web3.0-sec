const { defineConfig } = require('cypress');

module.exports = defineConfig({
  e2e: {
    baseUrl: process.env.CEG_BASE_URL || 'http://127.0.0.1:8080',
    setupNodeEvents(on, config) {
      return config;
    },
  },
});
