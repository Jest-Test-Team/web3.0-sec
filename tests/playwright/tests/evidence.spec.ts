import { test, expect } from '@playwright/test';

test('evidence collection page loads and shows a collect button', async ({ page }) => {
  // Adjust the path/selector to match the actual ChainEvidence Guard UI once it exists.
  await page.goto('/evidence/collect');
  await expect(page.getByRole('button', { name: /collect/i })).toBeVisible();
});
