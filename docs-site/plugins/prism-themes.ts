// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Code block themes: the two the site used, with the colours that were too
// faint on the painted background (the muted surface, set in custom.css)
// replaced by darker or lighter shades of the same hue.

import { themes, type PrismTheme } from "prism-react-renderer";

function recolor(theme: PrismTheme, replacements: Record<string, string>): PrismTheme {
  return {
    ...theme,
    // The theme's own background goes on the <pre> as an inline style and would
    // hide the muted surface that custom.css asks for.
    plain: { ...theme.plain, backgroundColor: "hsl(var(--muted))" },
    styles: theme.styles.map(({ types, style, languages }) => ({
      types,
      languages,
      style: {
        ...style,
        // Dimming by opacity lowers the contrast, so it is dropped.
        opacity: undefined,
        color: (style.color && replacements[style.color]) || style.color,
      },
    })),
  };
}

export const lightCodeTheme = recolor(themes.github, {
  "#999988": "#6b6b5f",
  "#e3116c": "#c20f5d",
  "#36acaa": "#1f7371",
  "#00a4db": "#006f94",
  "#d73a49": "#c22f3e",
});

export const darkCodeTheme = recolor(themes.oneDark, {
  "hsl(220, 10%, 40%)": "hsl(220, 10%, 60%)",
});
