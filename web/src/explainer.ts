/** 30-second explainer timeline (see explainer/STORYBOARD.md).
 *
 * Five shots of six seconds. No network access: only DOM timers and
 * class switches. Respects prefers-reduced-motion (no autoplay).
 */

export const SHOT_MS = 6000;

export const CAPTIONS = [
  "1/5 · The gap — the internet secures the connection, not the object.",
  "2/5 · Produce — every file gets its hash in a manifest.",
  "3/5 · Sign — one signature binds the manifest to its maker.",
  "4/5 · Send — the manifest travels with the data.",
  "5/5 · Verify — recheck every byte; changed? It fails, exactly there.",
];

function shots(): HTMLElement[] {
  return CAPTIONS.map((_, i) => {
    const el = document.getElementById(`shot-${i + 1}`);
    if (el === null) throw new Error(`missing shot-${i + 1}`);
    return el as unknown as HTMLElement;
  });
}

function show(index: number): void {
  const all = shots();
  all.forEach((el, i) => el.classList.toggle("active", i === index));
  document.querySelectorAll<HTMLButtonElement>("#dots button").forEach((dot, i) => {
    const current = i === index;
    dot.classList.toggle("current", current);
    dot.setAttribute("aria-current", current ? "true" : "false");
  });
  const caption = document.getElementById("caption");
  if (caption !== null) caption.textContent = CAPTIONS[index] ?? "";
}

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (node === null) throw new Error(`missing element #${id}`);
  return node as T;
}

export function createPlayer(): { dispose: () => void } {
  const playButton = el<HTMLButtonElement>("play-button");
  const replayButton = el<HTMLButtonElement>("replay-button");
  const dots = el("dots");

  let index = 0;
  let timer: number | undefined;
  let playing = false;

  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function stop(): void {
    window.clearInterval(timer);
    timer = undefined;
    playing = false;
    playButton.textContent = "Play";
  }

  function play(): void {
    if (playing) {
      stop();
      return;
    }
    if (index >= CAPTIONS.length - 1) index = 0;
    show(index);
    playing = true;
    playButton.textContent = "Pause";
    timer = window.setInterval(() => {
      if (index >= CAPTIONS.length - 1) {
        stop();
        return;
      }
      index += 1;
      show(index);
    }, SHOT_MS);
  }

  playButton.addEventListener("click", play);
  replayButton.addEventListener("click", () => {
    stop();
    index = 0;
    play();
  });

  CAPTIONS.forEach((caption, i) => {
    const dot = document.createElement("button");
    dot.type = "button";
    dot.textContent = `${i + 1}`;
    dot.setAttribute("aria-label", `Jump to shot ${i + 1}: ${caption}`);
    dot.addEventListener("click", () => {
      stop();
      index = i;
      show(index);
    });
    dots.appendChild(dot);
  });

  show(0);
  if (!reduceMotion) play();

  return {
    dispose: () => {
      stop();
    },
  };
}

if (typeof document !== "undefined" && document.getElementById("stage") !== null) {
  createPlayer();
}
