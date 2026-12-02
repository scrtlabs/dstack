// SecretVM policy engine tests. They start their own anvil node (Foundry) and
// do not use the Hardhat setup in test/setup.ts.
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/test-secretvm'],
  testMatch: ['**/*.test.ts'],
  testTimeout: 60000,
  verbose: true,
};
