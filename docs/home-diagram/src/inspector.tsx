// The inspector: a card floating over the diagram, docked on the half away
// from the box it explains. The prose never scrolls; the card grows to fit
// it, and only the artifact panel scrolls.
import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { useFlow } from "./context";
import { prettyJson } from "./json";
import { useSlice } from "./store";

const ICON_CLOSE = (
  <svg viewBox="0 0 16 16" aria-hidden="true">
    <path d="M4 4l8 8M12 4l-8 8" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
  </svg>
);

export function Inspector() {
  const { sim, store } = useFlow();
  const card = useSlice(store, (s) => s.card);
  const [tab, setTab] = useState(0);
  const [copied, setCopied] = useState(false);
  const titleRef = useRef<HTMLParagraphElement>(null);
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const preRef = useRef<HTMLPreElement>(null);

  useEffect(() => {
    setTab(0);
    setCopied(false);
    if (card?.focus) titleRef.current?.focus({ preventScroll: true });
  }, [card?.seq]);

  useEffect(() => {
    preRef.current?.scrollTo(0, 0);
  }, [card?.seq, tab]);

  useEffect(() => {
    if (!copied) return;
    const t = setTimeout(() => setCopied(false), 1200);
    return () => clearTimeout(t);
  }, [copied]);

  if (!card) return <div className="rsig-inspector" hidden />;

  const { item } = card;
  const art = item.artifacts[Math.min(tab, item.artifacts.length - 1)];
  const text = art.json ? prettyJson(art.text) : art.text;

  const onTabKey = (e: KeyboardEvent, i: number) => {
    const dir = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!dir) return;
    e.preventDefault();
    const j = (i + dir + item.artifacts.length) % item.artifacts.length;
    setTab(j);
    tabRefs.current[j]?.focus();
  };

  return (
    <div className="rsig-inspector" role="region" aria-labelledby="rsig-ins-title" data-side={card.side} data-low={card.low || undefined} data-tone={card.tone}>
      <div className="rsig-ins-head">
        <div>
          <p className="rsig-ins-kicker">{item.kicker}</p>
          <p className="rsig-ins-title" id="rsig-ins-title" role="heading" aria-level={3} aria-live="polite" tabIndex={-1} ref={titleRef}>
            {item.label}
          </p>
        </div>
        <button type="button" className="rsig-ins-close" aria-label="Close the inspector" onClick={() => sim.closeCard(true)}>
          {ICON_CLOSE}
        </button>
      </div>
      <div className="rsig-ins-text">
        <p className="rsig-ins-about" dangerouslySetInnerHTML={{ __html: item.about }} />
        <p className="rsig-ins-links">
          <span className="rsig-ins-links-label">Docs: </span>
          {item.links.map(([label, href], i) => (
            <span key={href}>
              {i > 0 && " · "}
              <a href={href}>{label}</a>
            </span>
          ))}
        </p>
      </div>
      <div className="rsig-ins-art">
        <div className="rsig-ins-tabs" role="tablist" aria-label="Artifacts">
          {item.artifacts.map((a, i) => (
            <button
              key={a.label}
              type="button"
              role="tab"
              className="rsig-ins-tab"
              aria-selected={i === tab}
              tabIndex={i === tab ? 0 : -1}
              ref={(el) => { tabRefs.current[i] = el; }}
              onClick={() => setTab(i)}
              onKeyDown={(e) => onTabKey(e, i)}
            >
              {a.label}
            </button>
          ))}
        </div>
        <div className="rsig-ins-filerow">
          <span className="rsig-ins-file">{art.file ?? ""}</span>
          <button
            type="button"
            className="rsig-copy"
            onClick={() => navigator.clipboard?.writeText(text).then(() => setCopied(true), () => {})}
          >
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <pre className={`rsig-ins-pre${art.wrap ? " is-wrap" : ""}`} tabIndex={0} role="tabpanel" ref={preRef}>
          <code>{text}</code>
        </pre>
      </div>
    </div>
  );
}
