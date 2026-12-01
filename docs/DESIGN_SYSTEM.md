# AgentShield frontend design system

The shared SentinelX image by RP UXCollab was reviewed in the browser. It uses a near-black command center with compact KPI cards, a three-panel analytics row, blue controls, cyan chart marks, violet risk accents, and an operational table below. The AgentShield overview uses those design cues with its own branding, a permission-aware sidebar, and evidence from AgentShield’s API. [Primary visual reference](https://chatgpt.com/s/i_6b0a02fe73508191b422453274050126)

The secondary Dribbble pages were consulted for navigation, compact tables, and detail panels. [Dashboard layout reference](https://dribbble.com/shots/26072541-Student-Portal-Dashboard-Web-App-Design) · [Security dashboards](https://dribbble.com/search/security-dashboard) · [SOC dashboards](https://dribbble.com/search/soc-dashboard)

- **Typography** uses local Inter Variable for the interface and JetBrains Mono Variable for timestamps, identifiers, and code.
- **Surfaces** use charcoal with a cool blue undertone, blue controls, and cyan and violet chart accents. The light theme uses corresponding semantic colors. Severity uses explicit text and color for critical, high, medium, low, and informational states.
- **Layout** uses a compact left navigation, a sticky top bar, a workspace canvas, and drawers for details. Cards use 12 px corners and restrained borders. Tables scroll inside their panels on narrow screens.
- **Tokens** live in `frontend/src/styles/theme.css`. The base spacing step is 4 px. Layout transitions are 180 ms and honor reduced-motion preferences. The navigation switches to an overlay at 1024 px and split panels stack at 768 px.
- **Interaction** uses visible focus, native controls, Radix dialogs and menus, explicit backend status, and confirmation for consequential decisions. Theme preference persists locally and supports dark, light, and system settings.
