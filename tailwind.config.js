/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        cf: {
          orange: "#F6821F",
          orangeDark: "#E56F0C",
          blue: "#0051C3",
          blueLight: "#2C7CB0",
        },
      },
      fontFamily: {
        sans: [
          "Inter",
          "Segoe UI",
          "Yu Gothic UI",
          "Meiryo",
          "system-ui",
          "sans-serif",
        ],
        mono: ["JetBrains Mono", "Cascadia Code", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
