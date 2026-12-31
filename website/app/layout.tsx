import type { Metadata } from 'next';
import { RootProvider } from 'fumadocs-ui/provider/next';
import './global.css';
import { appName } from '@/lib/shared';

export const metadata: Metadata = {
  title: { default: appName, template: `%s | ${appName}` },
  description: 'Minecraft 去中心化联机：玩家互为房主，分担区域 tick 与内容分发。',
};

export default function Layout({ children }: LayoutProps<'/'>) {
  return (
    <html lang="zh-CN" suppressHydrationWarning>
      <body className="flex flex-col min-h-screen">
        <RootProvider>{children}</RootProvider>
      </body>
    </html>
  );
}
