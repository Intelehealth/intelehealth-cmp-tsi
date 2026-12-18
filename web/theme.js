// Intelehealth theme for the Tailwind runtime: the pages use Tailwind's teal
// classes for the primary colour, so teal is remapped to the brand indigo
// (theme.css holds the same values as CSS variables). Loaded after the
// vendored Tailwind script on every page.
tailwind.config = {
    theme: {
        extend: {
            colors: {
                teal: {
                    50: '#f7f6ff',
                    100: '#ebe8fb',
                    200: '#d6d0f5',
                    300: '#b5aaea',
                    400: '#8b7bd8',
                    500: '#5f49c0',
                    600: '#321a94',
                    700: '#281478',
                    800: '#2a2750',
                    900: '#09062f'
                }
            },
            fontFamily: {
                sans: ["'Quattrocento Sans'", 'ui-sans-serif', 'system-ui', 'sans-serif']
            }
        }
    }
};
