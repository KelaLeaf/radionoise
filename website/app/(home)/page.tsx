import Link from 'next/link';
import { Card, buttonVariants } from '@heroui/react';
import { GameIcon } from '@/components/game-icons';

const features = [
  {
    icon: 'user-group',
    title: '玩家互为房主',
    text: '房间由在线玩家共同维持。没有单独的中心服务器，玩家离开时把区域交给其他房主。',
  },
  {
    icon: 'map',
    title: '区域所有权',
    text: '以区域为单位分配 tick 权，所有权带 epoch。交接后旧 epoch 的消息失效。',
  },
  {
    icon: 'cloud-download',
    title: '按需分发内容',
    text: '逻辑、数据与资源包按内容寻址。客户端只下载本地缺少的 blob。',
  },
  {
    icon: 'folder',
    title: '资源包随清单更新',
    text: '服务端清单决定资源包的保留与更新。变化的文件按 blob 增量拉取。',
  },
];

export default function HomePage() {
  return (
    <main className="mx-auto flex w-full max-w-5xl flex-1 flex-col gap-16 px-6 py-16">
      <section className="flex flex-col items-start gap-6">
        <GameIcon name="controller" className="size-14 text-fd-primary" />
        <div className="flex flex-col gap-3">
          <h1 className="text-4xl font-semibold tracking-tight sm:text-5xl">RADIONOISE</h1>
          <p className="max-w-2xl text-lg text-fd-muted-foreground">
            Minecraft 去中心化联机。玩家互为房主，分担区域 tick 与内容分发；权威失联时，本机可以继续运行已拥有的区域。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Link href="/docs" className={buttonVariants({ variant: 'primary', size: 'lg' })}>
            阅读文档
          </Link>
          <a
            href="https://github.com/KelaLeaf/radionoise"
            className={buttonVariants({ variant: 'outline', size: 'lg' })}
          >
            GitHub
          </a>
        </div>
        <p className="text-sm text-fd-muted-foreground">0.1.0 · 开发中，尚未发布可玩版本</p>
      </section>

      <section className="grid gap-4 sm:grid-cols-2">
        {features.map((feature) => (
          <Card key={feature.title} className="h-full">
            <Card.Header>
              <div className="mb-2 flex items-center gap-3">
                <GameIcon name={feature.icon} className="size-7 shrink-0 text-fd-primary" />
                <Card.Title>{feature.title}</Card.Title>
              </div>
              <Card.Description>{feature.text}</Card.Description>
            </Card.Header>
          </Card>
        ))}
      </section>

      <section className="flex flex-col gap-3 text-sm text-fd-muted-foreground">
        <h2 className="text-lg font-medium text-fd-foreground">当前进度</h2>
        <p>
          协议、内容缓存、Pumpkin 插件、NeoForge 客户端和文件级资源包下发已跑通。区域摘要、所有权分配与崩溃续玩仍在开发中。
        </p>
        <p>Linux x86_64 已构建并测试，Windows 与 macOS 尚未验证。</p>
        <p>
          源码在 <a className="text-fd-primary underline" href="https://github.com/KelaLeaf/radionoise">GitHub</a>，
          内核补丁在 <a className="text-fd-primary underline" href="https://github.com/KelaLeaf/radionoise-patch">radionoise-patch</a>。
        </p>
      </section>
    </main>
  );
}
