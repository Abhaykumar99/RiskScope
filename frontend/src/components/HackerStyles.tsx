/** Shared CSS keyframe animations injected as a <style> tag for the
 *  terminal/hacker aesthetic scan UI.  Import and render once per page. */
export function HackerStyles() {
  return (
    <style>{`
      @keyframes cursor-blink {
        0%, 49% { opacity: 1; }
        50%, 100% { opacity: 0; }
      }
      @keyframes progress-fill {
        0%   { width: 8%;  }
        100% { width: 93%; }
      }
      @keyframes scanline-sweep {
        0%   { top: -8%; }
        100% { top: 108%; }
      }
      @keyframes text-flicker {
        0%, 86%, 92%, 100% { opacity: 1; }
        87%, 91% { opacity: 0.82; }
        88% { opacity: 0.35; }
        89% { opacity: 0.95; }
        90% { opacity: 0.5;  }
      }
      @keyframes glow-pulse {
        0%, 100% { text-shadow: 0 0 6px #4ade80, 0 0 12px rgba(74,222,128,0.4); }
        50%       { text-shadow: 0 0 10px #4ade80, 0 0 20px rgba(74,222,128,0.6), 0 0 30px rgba(74,222,128,0.2); }
      }
      @keyframes border-glow {
        0%, 100% { box-shadow: 0 0 6px rgba(74,222,128,0.2), inset 0 0 6px rgba(74,222,128,0.05); }
        50%       { box-shadow: 0 0 14px rgba(74,222,128,0.4), inset 0 0 10px rgba(74,222,128,0.08); }
      }
    `}</style>
  )
}
