/// <reference types="cypress" />

describe('ChainEvidence Guard evidence flow', () => {
  it('shows the evidence collection form', () => {
    // Adjust path/selector to match the actual UI once it exists.
    cy.visit('/evidence/collect');
    cy.get('[data-cy="collect-button"]').should('be.visible');
  });
});
