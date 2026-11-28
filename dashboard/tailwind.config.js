/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#0B1220",
        "deep-navy": "#1B2A41",
        steel: "#3F6A8A",
        mist: "#E8EDF3",
        amber: "#F2B441",
        "signal-red": "#B7403A",
        "moss-green": "#3E8E6B",
      },
    },
  },
  plugins: [],
};
