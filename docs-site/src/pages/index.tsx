import type { ReactNode } from "react";
import clsx from "clsx";
import Link from "@docusaurus/Link";
import Translate, { translate } from "@docusaurus/Translate";
import useDocusaurusContext from "@docusaurus/useDocusaurusContext";
import Layout from "@theme/Layout";

import HomepageFeatures from "@site/src/components/HomepageFeatures";
import HomepageShowcase from "@site/src/components/HomepageShowcase";
import styles from "./index.module.css";

function HomepageHero(): ReactNode {
  const { siteConfig } = useDocusaurusContext();
  return (
    <header className={clsx("hero", styles.hero)}>
      <div className="container">
        <p className={styles.heroEyebrow}>
          <Translate id="homepage.hero.eyebrow">
            Apache-2.0 · Self-hosted
          </Translate>
        </p>
        <h1 className={styles.heroTitle}>{siteConfig.title}</h1>
        <p className={styles.heroSubtitle}>
          <Translate id="homepage.hero.subtitle">
            Open-source SCA and security posture: dependencies, pipeline
            results, and evidence in one place. No per-seat licensing.
          </Translate>
        </p>
        <div className={styles.heroCtas}>
          <Link
            className="button button--primary button--lg"
            to="/docs/quickstart"
          >
            <Translate id="homepage.hero.cta.quickstart">
              Quickstart
            </Translate>
          </Link>
          <Link
            className="button button--outline button--secondary button--lg"
            href="https://bomlens.github.io/bomlens-portal/demo/"
          >
            <Translate id="homepage.hero.cta.demo">Try the demo</Translate>
          </Link>
          <Link
            className="button button--outline button--secondary button--lg"
            to="/docs/intro"
          >
            <Translate id="homepage.hero.cta.docs">Read the docs</Translate>
          </Link>
          <Link
            className="button button--outline button--secondary button--lg"
            href="https://github.com/bomlens/bomlens-portal"
          >
            <Translate id="homepage.hero.cta.github">GitHub</Translate>
          </Link>
        </div>
        <div className={styles.heroCommand} aria-label={translate({
          id: "homepage.hero.command.aria",
          message: "Start with a few commands",
        })}>
          <code>
            <span className={styles.heroCommandPrompt}>$</span>{" "}
            git clone https://github.com/bomlens/bomlens-portal.git &amp;&amp;{" "}
            cd bomlens-portal
            <br />
            <span className={styles.heroCommandPrompt}>$</span>{" "}
            cp .env.example .env
            <br />
            <span className={styles.heroCommandPrompt}>$</span>{" "}
            docker-compose -f docker-compose.dev.yml run --rm backend alembic upgrade head
            <br />
            <span className={styles.heroCommandPrompt}>$</span>{" "}
            docker-compose -f docker-compose.dev.yml up -d
            <br />
            <span className={styles.heroCommandPrompt}>$</span>{" "}
            docker-compose -f docker-compose.dev.yml exec backend python -m scripts.seed_demo --demo-only
          </code>
          <p className={styles.heroCommandHint}>
            <Translate id="homepage.hero.command.hint">
              These commands start a development stack on your computer, with demo data. Open http://localhost:5173. Sign-in accounts and next steps:
            </Translate>{" "}
            <Link to="/docs/quickstart">
              <Translate id="homepage.hero.command.hintLink">Quickstart</Translate>
            </Link>
            <br />
            <Translate id="homepage.hero.command.serverHint">
              To install on a server, do not use this stack. Follow:
            </Translate>{" "}
            <Link to="/docs/installation/docker-compose">
              <Translate id="homepage.hero.command.serverHintLink">Install with Docker Compose</Translate>
            </Link>
          </p>
        </div>
        <dl className={styles.heroStats} aria-label={translate({
          id: "homepage.hero.stats.aria",
          message: "Project highlights",
        })}>
          <div className={styles.stat}>
            <dt>30+</dt>
            <dd>
              <Translate id="homepage.hero.stats.languages">
                languages &amp; build systems detected
              </Translate>
            </dd>
          </div>
          <div className={styles.stat}>
            <dt>NVD · OSV · GHSA</dt>
            <dd>
              <Translate id="homepage.hero.stats.feeds">
                matched by the Trivy engine; EPSS and CISA KEV are added from separate feeds
              </Translate>
            </dd>
          </div>
          <div className={styles.stat}>
            <dt>EN · KO</dt>
            <dd>
              <Translate id="homepage.hero.stats.i18n">
                bilingual UI &amp; documentation from day one
              </Translate>
            </dd>
          </div>
        </dl>
      </div>
    </header>
  );
}

export default function Home(): ReactNode {
  return (
    <Layout
      title={translate({
        id: "homepage.meta.title",
        message: "Open-source SCA and security posture",
      })}
      description={translate({
        id: "homepage.meta.description",
        message:
          "Open-source SCA and security posture: dependencies, pipeline results, and evidence in one place",
      })}
    >
      <HomepageHero />
      <main>
        <HomepageFeatures />
        <HomepageShowcase />
      </main>
    </Layout>
  );
}
