// BomLens Portal: Docusaurus configuration.
//
// Two locales (en, ko) ship together at GA per CLAUDE.md. The site is built
// on every push to `main` by .github/workflows/docs.yml and deployed to
// GitHub Pages at https://bomlens.github.io/bomlens-portal/.

import bomlensTokensPlugin from "./plugins/bomlens-tokens";
import nulCharactersPlugin from "./plugins/nul-characters";
import { darkCodeTheme, lightCodeTheme } from "./plugins/prism-themes";
import redirectsPlugin, { FORWARDS } from "./plugins/redirects";
import type { Config } from "@docusaurus/types";
import type * as Preset from "@docusaurus/preset-classic";

const config: Config = {
  title: "BomLens Portal",
  tagline:
    "Open-source SCA and security posture: dependencies, pipeline results, and evidence in one place",
  favicon: "img/favicon.svg",

  url: "https://bomlens.github.io",
  baseUrl: "/bomlens-portal/",

  organizationName: "bomlens",
  projectName: "bomlens-portal",
  deploymentBranch: "gh-pages",
  trailingSlash: false,

  // `throw`, not `warn`. Nothing read the warnings: the site is only built on
  // a push to main, after review, where a broken link becomes a log line in a
  // deploy that already succeeded. The corpus is at zero broken links today,
  // so the strict setting costs nothing and the docs-build job in ci.yml turns
  // the next one into a failing check on the pull request that introduced it.
  onBrokenLinks: "throw",
  // The id of a page title does not count as an anchor: link to the page.
  onBrokenAnchors: "throw",

  markdown: {
    mermaid: true,
    hooks: {
      // Same reasoning. Lives under `markdown.hooks` because the top-level
      // `onBrokenMarkdownLinks` is deprecated and goes away in Docusaurus v4 —
      // the build warned about it on every run.
      onBrokenMarkdownLinks: "throw",
    },
  },

  i18n: {
    defaultLocale: "en",
    locales: ["en", "ko"],
    localeConfigs: {
      en: { label: "English", direction: "ltr", htmlLang: "en-US" },
      ko: { label: "한국어", direction: "ltr", htmlLang: "ko-KR" },
    },
  },

  presets: [
    [
      "classic",
      {
        docs: {
          sidebarPath: "./sidebars.ts",
          // Source of truth lives in this monorepo. Doc edits are encouraged
          // via PR — the "Edit this page" link below targets the right path.
          editUrl:
            "https://github.com/bomlens/bomlens-portal/edit/main/docs-site/",
          editLocalizedFiles: true,
          showLastUpdateAuthor: false,
          showLastUpdateTime: true,
        },
        blog: false,
        // Pages that only forward to their new address, and the page left at the
        // address of the discontinued hosted demo.
        sitemap: {
          ignorePatterns: [...Object.keys(FORWARDS), "docs/installation/gcp-deploy"].map(
            (from) => `**/${from}`,
          ),
        },
        theme: {
          customCss: "./src/css/custom.css",
        },
      } satisfies Preset.Options,
    ],
    // v2.1 Track B (B4): API reference hosting via redocusaurus (Redoc).
    // The spec is a STATIC, committed snapshot at static/openapi.json,
    // regenerated from FastAPI's app.openapi() by scripts/dump_openapi.py and
    // guarded against drift in CI (ci.yml backend test job). The docs build
    // therefore needs no running backend. Rendered at /reference/api so it sits
    // next to the hand-written API overview. The same static route is emitted
    // for both locales; the spec itself is language-neutral (HTTP contract).
    [
      "redocusaurus",
      {
        specs: [
          {
            id: "trustedoss-api",
            spec: "static/openapi.json",
            route: "/reference/api",
          },
        ],
        theme: {
          // The BomLens brand blue, the site's primary in the light theme.
          primaryColor: "#1d4ed8",
          // Links and buttons on the dark canvas need the lighter shade.
          primaryColorDark: "#60a5fa",
        },
      },
    ],
  ],

  themeConfig: {
    image: "img/social-card.png",
    colorMode: {
      defaultMode: "light",
      disableSwitch: false,
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: "BomLens Portal",
      logo: {
        alt: "BomLens Portal Logo",
        src: "img/logo.svg",
      },
      items: [
        {
          type: "docSidebar",
          sidebarId: "docs",
          position: "left",
          label: "Docs",
        },
        {
          to: "/docs/installation/docker-compose",
          label: "Install",
          position: "left",
        },
        {
          to: "/docs/user-guide/dashboard",
          label: "User guide",
          position: "left",
        },
        {
          to: "/docs/admin-guide/users-and-teams",
          label: "Admin",
          position: "left",
        },
        {
          to: "/docs/ci-integration/github-actions",
          label: "CI",
          position: "left",
        },
        {
          to: "/docs/reference/architecture",
          label: "Reference",
          position: "left",
        },
        {
          to: "/reference/api",
          label: "API reference",
          position: "left",
        },
        {
          href: "https://bomlens.github.io/bomlens-portal/demo/",
          label: "Demo",
          position: "right",
        },
        { type: "localeDropdown", position: "right" },
        {
          href: "https://github.com/bomlens/bomlens-portal",
          label: "GitHub",
          position: "right",
        },
      ],
    },
    footer: {
      style: "light",
      links: [
        {
          title: "Docs",
          items: [
            { label: "Introduction", to: "/docs/intro" },
            { label: "Install", to: "/docs/installation/docker-compose" },
            { label: "Admin guide", to: "/docs/admin-guide/users-and-teams" },
            { label: "CI integration", to: "/docs/ci-integration/github-actions" },
          ],
        },
        {
          title: "Project",
          items: [
            {
              label: "GitHub",
              href: "https://github.com/bomlens/bomlens-portal",
            },
            {
              label: "Issues",
              href: "https://github.com/bomlens/bomlens-portal/issues",
            },
            {
              label: "Releases",
              href: "https://github.com/bomlens/bomlens-portal/releases",
            },
            {
              label: "Security policy",
              href: "https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md",
            },
          ],
        },
        {
          title: "Reference",
          items: [
            { label: "Architecture", to: "/docs/reference/architecture" },
            { label: "Environment variables", to: "/docs/reference/env-variables" },
            { label: "API overview", to: "/docs/reference/api-overview" },
            { label: "API reference (Redoc)", to: "/reference/api" },
          ],
        },
      ],
      // No year: the Korean mirror of this string lives in a static theme
      // translation JSON (i18n/ko/docusaurus-theme-classic/footer.json) that
      // cannot interpolate one, so a year here drifts out of sync with it every
      // January. The copyright year of record is in LICENSE and NOTICE. The
      // holder matches those two files rather than the GitHub org name.
      copyright: `Copyright © BomLens Portal contributors. Licensed under Apache-2.0.`,
    },
    prism: {
      theme: lightCodeTheme,
      darkTheme: darkCodeTheme,
      additionalLanguages: [
        "bash",
        "yaml",
        "json",
        "toml",
        "python",
        "typescript",
        "tsx",
        "groovy",
        "docker",
      ],
    },
  } satisfies Preset.ThemeConfig,

  // Offline lunr-style search. Ships an index per locale; KO tokenizer is
  // bundled. Cmd+K / Ctrl+K opens the search bar by default. No external service.
  themes: [
    [
      "@easyops-cn/docusaurus-search-local",
      {
        hashed: true,
        language: ["en", "ko"],
        indexBlog: false,
        indexPages: false,
        docsRouteBasePath: "/docs",
        highlightSearchTermsOnTargetPage: true,
        searchResultLimits: 8,
        // The maintainers' install test list outranks the install guide for
        // "install"; it stays readable but is left out of search.
        ignoreFiles: [/uat-checklist/],
      },
    ],
    "@docusaurus/theme-mermaid",
  ],

  // nulCharactersPlugin comes first: see the note in its file.
  plugins: [nulCharactersPlugin, bomlensTokensPlugin, redirectsPlugin],
};

export default config;
