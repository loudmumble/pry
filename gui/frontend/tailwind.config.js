/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        burp: {
          bg: '#282b30',
          panel: '#2b2e33',
          sidebar: '#1e2127',
          border: '#3d4148',
          accent: '#e8612c',
          'accent-hover': '#ff7a42',
          text: '#abb2bf',
          'text-bright': '#e6e6e6',
          'text-muted': '#5c6370',
          selected: '#2c313a',
          'method-get': '#61afef',
          'method-post': '#98c379',
          'method-put': '#e5c07b',
          'method-delete': '#e06c75',
          'method-patch': '#c678dd',
          'status-2xx': '#98c379',
          'status-3xx': '#e5c07b',
          'status-4xx': '#e06c75',
          'status-5xx': '#be5046',
          'severity-high': '#e06c75',
          'severity-medium': '#e5c07b',
          'severity-low': '#61afef',
          'severity-info': '#5c6370',
        }
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace'],
        ui: ['Inter', '-apple-system', 'sans-serif'],
      }
    }
  },
  plugins: []
}
