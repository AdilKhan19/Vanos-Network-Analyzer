/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // Cyberspace HUD palette: deep void black + navy panels
        bg: { DEFAULT: '#030712', 2: '#0b0f19' },
        surface: { DEFAULT: '#0a1628', 2: '#0f2036', 3: '#16304d' },
        accent: { DEFAULT: 'rgb(var(--accent) / <alpha-value>)', 2: 'rgb(var(--accent-2) / <alpha-value>)' },
        ink: { DEFAULT: '#e6faff', 2: '#8fb3c7', 3: '#6b8ca3' },
        line: 'rgba(0,240,255,0.16)',
        sev: {
          critical: '#ff0055',
          high: '#ffaa00',
          medium: '#f5e642',
          low: '#4da6ff',
          secure: '#00ff9d',
        },
      },
      fontFamily: {
        sans: ['"JetBrains Mono Variable"', '"Share Tech Mono"', 'ui-monospace', 'monospace'],
        mono: ['"JetBrains Mono Variable"', '"Share Tech Mono"', 'ui-monospace', 'monospace'],
        display: ['"Orbitron Variable"', 'Orbitron', '"JetBrains Mono Variable"', 'sans-serif'],
      },
      borderRadius: { DEFAULT: '2px', sm: '2px', md: '2px', lg: '3px', xl: '4px' },
      boxShadow: {
        panel: 'inset 0 0 28px rgba(0,240,255,0.04), inset 0 1px 0 rgba(0,240,255,0.14)',
        glow: '0 0 0 1px rgba(0,240,255,0.55), 0 0 18px -2px rgba(0,240,255,0.55)',
        neon: '0 0 15px rgba(0,240,255,0.6)',
        alert: '0 0 15px rgba(255,0,85,0.7)',
      },
      fontSize: { '2xs': ['10.5px', '14px'] },
      keyframes: {
        'holo-spin': { to: { transform: 'rotate(360deg)' } },
        'holo-spin-rev': { to: { transform: 'rotate(-360deg)' } },
        'scan-move': { from: { transform: 'translateY(-160px)' }, to: { transform: 'translateY(100vh)' } },
        'blink': { '0%,100%': { opacity: '1' }, '50%': { opacity: '0.25' } },
      },
      animation: {
        'holo-spin': 'holo-spin 22s linear infinite',
        'holo-spin-rev': 'holo-spin-rev 34s linear infinite',
        'scan-move': 'scan-move 8s linear infinite',
        'blink': 'blink 1.4s ease-in-out infinite',
      },
    },
  },
  plugins: [],
}
