import { gameIcons } from "./game-icons-data";

export function GameIcon({ name, className }: { name: string; className?: string }) {
  const icon = gameIcons[name];
  if (!icon) return null;
  return (
    <svg
      aria-hidden="true"
      className={className}
      width="24"
      height="24"
      fill="currentColor"
      viewBox={icon.viewBox}
      dangerouslySetInnerHTML={{ __html: icon.body }}
    />
  );
}
