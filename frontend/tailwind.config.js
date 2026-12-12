/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        ink: '#1E1E1E',
        surface: {
          DEFAULT: '#212121',
          raised: '#2B2B2B',
          overlay: '#353535',
        },
        border: {
          DEFAULT: '#3C3C3C',
          subtle: '#2A2A2A',
          active: '#4D4D4D',
        },
        fg: {
          DEFAULT: '#FFFFFF',
          muted: '#B5B5B5',
          dim: '#B5B5B5',
        },
        lime: {
          DEFAULT: '#2196F3',
          hover: '#42A5F5',
          pressed: '#1976D2',
          contrast: '#1E1E1E',
        },
        alert: {
          crit: {
            DEFAULT: '#FF5252',
            text: '#FF8A80',
            bg: 'rgba(255, 82, 82, 0.12)',
            border: 'rgba(255, 82, 82, 0.40)',
          },
          med: {
            DEFAULT: '#FB8C00',
            text: '#FFB74D',
            bg: 'rgba(251, 140, 0, 0.12)',
            border: 'rgba(251, 140, 0, 0.40)',
          },
        },
      },
      fontFamily: {
        sans: ['"Space Grotesk"', '-apple-system', 'BlinkMacSystemFont', '"Segoe UI"', 'Roboto', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      boxShadow: {
        'lime-glow': '0 0 14px rgba(33, 150, 243, 0.35)',
        'focus-ring': '0 0 0 2px #1E1E1E, 0 0 0 4px #2196F3',
      },
      borderRadius: {
        instrument: '4px',
      },
    },
  },
  plugins: [],
};
