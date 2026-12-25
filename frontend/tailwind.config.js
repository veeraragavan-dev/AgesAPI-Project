/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#050A14',
          900: '#070E1D',
          850: '#0B1426',
          800: '#0F1B33',
          700: '#162442',
          600: '#1E3158',
        },
        cyber: {
          green: '#00E699',
          emerald: '#10B981',
          cyan: '#22D3EE',
          teal: '#06B6D4',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      boxShadow: {
        glass: '0 8px 32px 0 rgba(2, 6, 23, 0.45)',
        glow: '0 0 24px -6px rgba(0, 230, 153, 0.35)',
        cyanGlow: '0 0 24px -6px rgba(34, 211, 238, 0.35)',
      },
    },
  },
  plugins: [],
};
