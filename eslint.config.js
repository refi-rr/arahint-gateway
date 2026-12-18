import firebaseRulesPlugin from '@firebase/eslint-plugin-security-rules';

export default [
  {
    ignores: ['dist/**/*', 'node_modules/**/*', 'gateway-rust/**/*', 'docker/**/*'],
  },
  firebaseRulesPlugin.configs['flat/recommended'],
];
