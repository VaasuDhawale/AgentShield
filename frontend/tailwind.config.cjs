module.exports = {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: { extend: { fontFamily: { sans: ['Inter Variable', 'system-ui'], mono: ['JetBrains Mono Variable', 'monospace'] } } },
  corePlugins: { preflight: false },
};
