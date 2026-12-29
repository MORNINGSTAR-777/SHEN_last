# SHEN Dashboard Theme and UI Changes

This document summarizes the theme and interface changes made to the React dashboard.

## Theme selection and persistence

- Added a Dark/Light toggle beside the Portal link in the dashboard header.
- The dashboard defaults to dark mode and saves the selected theme in `localStorage` under `shen-theme`.
- Theme colors are provided through shared CSS custom properties so charts, panels, login styles, and diagrams can reuse the palette.

## Light-theme palette and surfaces

- Set the full-page light-theme background to `#CCCCCC`.
- Set shadowed cards and panels to the very light gray `#F8F9FB`.
- Darkened light-theme text and semantic accents for readability while retaining their gold, tenant, and alert color roles.
- Set selected navigation and control states to `#CDAA5D` with dark text.
- Kept the dark-theme palette unchanged.

## Header and scrolling

- Extended the sticky dashboard header to the viewport edges while keeping its contents aligned with the centered dashboard.
- Added a translucent, blurred glass treatment and a subtle shadow to the header in light mode.
- Styled light-mode scrollbars with a gray track and thumb.

## Contrast and dashboard details

- Darkened light-theme node fills, labels, dividers, and markers in the cross-cloud attack graph.
- Improved light-theme text contrast in AI Threat Analysis, the live event stream, and structured explanation details.
- Updated login-page styles and the app loading background to use theme tokens instead of fixed dark colors.
- Made chart tooltips follow the current theme.

## Theme and report interactions

- Added a centered sun/moon transition animation when switching themes. The animation follows the direction of the change and is hidden for users who prefer reduced motion.
- Matched the light-theme Download JSON Report button to the SHEN AI Assistant button.

## Implementation files

- `src/theme.css` — shared dark and light color tokens.
- `src/style.css` — dashboard surfaces, header, scrollbar, selected states, contrast fixes, and animations.
- `src/App.tsx` — theme persistence, toggle behavior, and transition animation markup.
- `src/components/AttackGraphView.tsx` — theme-aware graph node and marker colors.
- `src/login.css`, `src/main.tsx`, and `index.html` — theme-aware login and initial loading/page backgrounds.

## Validation

- `npm run build` completes successfully.
- Browser checks verified the light-page background, header glass effect, selected-state colors, theme transition, and report/assistant button color match.
