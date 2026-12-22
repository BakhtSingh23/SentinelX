/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: {
          950: '#050810',
          900: '#070c16',
          850: '#0a111d',
          800: '#0d1626',
          750: '#111d31',
          700: '#16233a',
          600: '#1d2d47',
          500: '#25384f',
        },
        line: '#1a2740',
        accent: {
          DEFAULT: '#22d3ee',
          dim: '#0e7490',
          soft: 'rgba(34, 211, 238, 0.12)',
        },
        sev: {
          critical: '#fb7185',
          high: '#fb923c',
          medium: '#fbbf24',
          low: '#38bdf8',
          info: '#94a3b8',
        },
        stage: {
          recon: '#38bdf8',
          access: '#a78bfa',
          dos: '#fb7185',
          c2: '#fb923c',
          exfil: '#f43f5e',
          anomaly: '#94a3b8',
        },
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      boxShadow: {
        panel: '0 1px 0 0 rgba(255,255,255,0.03) inset, 0 12px 32px -18px rgba(0,0,0,0.9)',
        glow: '0 0 0 1px rgba(34,211,238,0.25), 0 0 24px -6px rgba(34,211,238,0.35)',
      },
      keyframes: {
        pulseDot: {
          '0%, 100%': { opacity: '1', transform: 'scale(1)' },
          '50%': { opacity: '0.35', transform: 'scale(0.85)' },
        },
        riseIn: {
          from: { opacity: '0', transform: 'translateY(6px)' },
          to: { opacity: '1', transform: 'translateY(0)' },
        },
        sweep: {
          from: { transform: 'translateX(-100%)' },
          to: { transform: 'translateX(100%)' },
        },
      },
      animation: {
        pulseDot: 'pulseDot 1.8s ease-in-out infinite',
        riseIn: 'riseIn 220ms ease-out both',
        sweep: 'sweep 1.6s ease-in-out infinite',
      },
    },
  },
  plugins: [],
}
