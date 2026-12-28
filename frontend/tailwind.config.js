/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#050912",
        navy: {
          950: "#070d19",
          900: "#0b1324",
          850: "#0f1a30",
          800: "#15233e",
          700: "#1f3255",
        },
        cyan: {
          400: "#22d3ee",
          500: "#06b6d4",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      boxShadow: {
        glow: "0 0 24px -6px rgba(6, 182, 212, 0.35)",
        "glow-emerald": "0 0 20px -6px rgba(16, 185, 129, 0.35)",
        "glow-red": "0 0 20px -6px rgba(239, 68, 68, 0.35)",
      },
    },
  },
  plugins: [],
};
