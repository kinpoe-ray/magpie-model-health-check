import { startServer } from './server.js';

let instance;

export default {
  id: 'magpie-model-health-check',
  server: async (_input, options = {}) => {
    instance ??= startServer(options).catch((error) => {
      instance = undefined;
      throw error;
    });
    await instance;
    return {};
  },
};
