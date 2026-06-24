import type { Metadata, Viewport } from 'next';
import { ConfigProvider, App as AntdApp, theme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import 'antd/dist/reset.css';
import './globals.css';

export const metadata: Metadata = {
  title: '证书速查分析平台',
  description: 'SSL 证书 / 子域名 / WHOIS / CT 日志 / 企业工商信息 一站式安全分析',
};

export const viewport: Viewport = {
  width: 'device-width',
  initialScale: 1,
  maximumScale: 5,
  themeColor: '#0a0f1c',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="zh-CN">
      <body style={{ margin: 0, background: 'transparent' }}>
        {/* 全局 Grainient 风格动态背景 —— 应用到所有页面 */}
        <div
          aria-hidden="true"
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 0,
            pointerEvents: 'none',
            background: 'linear-gradient(180deg, #0a0f1c 0%, #07091a 100%)',
          }}
        >
          {/* 光球 1 */}
          <div
            className="grainient-blob-1"
            style={{
              position: 'absolute',
              width: '55vmax',
              height: '55vmax',
              top: '-18vmax',
              left: '-10vmax',
              background:
                'conic-gradient(from 120deg at 50% 50%, #6366f1 0deg, #8b5cf6 90deg, #3b82f6 180deg, #6366f1 360deg)',
              filter: 'blur(40px) saturate(1.3)',
              borderRadius: '50%',
              mixBlendMode: 'screen',
              opacity: 0.22,
            }}
          />
          {/* 光球 2 */}
          <div
            className="grainient-blob-2"
            style={{
              position: 'absolute',
              width: '50vmax',
              height: '50vmax',
              top: '-5vmax',
              right: '-15vmax',
              background:
                'conic-gradient(from 240deg at 50% 50%, #ec4899 0deg, #a855f7 120deg, #f97316 240deg, #ec4899 360deg)',
              filter: 'blur(45px) saturate(1.4)',
              borderRadius: '50%',
              mixBlendMode: 'screen',
              opacity: 0.19,
            }}
          />
          {/* 光球 3 */}
          <div
            className="grainient-blob-3"
            style={{
              position: 'absolute',
              width: '60vmax',
              height: '60vmax',
              bottom: '-25vmax',
              left: '15vmax',
              background:
                'conic-gradient(from 0deg at 50% 50%, #22d3ee 0deg, #3b82f6 90deg, #10b981 210deg, #22d3ee 360deg)',
              filter: 'blur(50px) saturate(1.3)',
              borderRadius: '50%',
              mixBlendMode: 'screen',
              opacity: 0.18,
            }}
          />
          {/* 柔化层 */}
          <div
            style={{
              position: 'absolute',
              inset: 0,
              background:
                'radial-gradient(ellipse at center, transparent 30%, rgba(10,15,28,0.55) 75%, rgba(7,9,26,0.85) 100%)',
            }}
          />
          {/* 噪点层 */}
          <div
            className="grainient-grain"
            style={{
              position: 'absolute',
              inset: 0,
              opacity: 0.1,
              mixBlendMode: 'overlay',
              backgroundImage:
                'url("data:image/svg+xml;utf8,<svg xmlns=%27http://www.w3.org/2000/svg%27 width=%27200%27 height=%27200%27><filter id=%27n%27><feTurbulence type=%27fractalNoise%27 baseFrequency=%270.85%27 numOctaves=%272%27 stitchTiles=%27stitch%27/></filter><rect width=%27100%25%27 height=%27100%25%27 filter=%27url(%23n)%27 opacity=%270.7%27/></svg>")',
              backgroundSize: '200px 200px',
            }}
          />
        </div>

        <style>{`
          @keyframes grainient-blob-1-keyframes {
            0%   { transform: translate3d(0, 0, 0) rotate(0deg) scale(1); opacity: 0.32; }
            25%  { transform: translate3d(18vmax, 8vmax, 0) rotate(90deg) scale(1.15); opacity: 0.38; }
            50%  { transform: translate3d(10vmax, 20vmax, 0) rotate(180deg) scale(0.95); opacity: 0.30; }
            75%  { transform: translate3d(-8vmax, 12vmax, 0) rotate(270deg) scale(1.1); opacity: 0.34; }
            100% { transform: translate3d(0, 0, 0) rotate(360deg) scale(1); opacity: 0.32; }
          }
          @keyframes grainient-blob-2-keyframes {
            0%   { transform: translate3d(0, 0, 0) rotate(0deg) scale(1); opacity: 0.29; }
            30%  { transform: translate3d(-15vmax, 10vmax, 0) rotate(-110deg) scale(1.2); opacity: 0.36; }
            60%  { transform: translate3d(-20vmax, 25vmax, 0) rotate(-220deg) scale(0.9); opacity: 0.26; }
            100% { transform: translate3d(0, 0, 0) rotate(-360deg) scale(1); opacity: 0.29; }
          }
          @keyframes grainient-blob-3-keyframes {
            0%   { transform: translate3d(0, 0, 0) rotate(0deg) scale(1); opacity: 0.28; }
            20%  { transform: translate3d(12vmax, -10vmax, 0) rotate(70deg) scale(1.18); opacity: 0.34; }
            55%  { transform: translate3d(-12vmax, -20vmax, 0) rotate(200deg) scale(0.88); opacity: 0.24; }
            100% { transform: translate3d(0, 0, 0) rotate(360deg) scale(1); opacity: 0.28; }
          }
          @keyframes grainient-grain-keyframes {
            0%   { transform: translate(0, 0); }
            20%  { transform: translate(-3%, -2%); }
            40%  { transform: translate(2%, -4%); }
            60%  { transform: translate(-2%, 3%); }
            80%  { transform: translate(4%, 1%); }
            100% { transform: translate(0, 0); }
          }
          .grainient-blob-1 { animation: grainient-blob-1-keyframes 15.2s ease-in-out infinite; }
          .grainient-blob-2 { animation: grainient-blob-2-keyframes 19s ease-in-out infinite; }
          .grainient-blob-3 { animation: grainient-blob-3-keyframes 22.8s ease-in-out infinite; }
          .grainient-grain { animation: grainient-grain-keyframes 5.7s steps(6) infinite; }
        `}</style>

        <ConfigProvider
          locale={zhCN}
          theme={{
            algorithm: theme.darkAlgorithm,
            token: {
              colorPrimary: '#6366f1',
              colorInfo: '#6366f1',
              colorSuccess: '#52c41a',
              colorWarning: '#faad14',
              colorError: '#ff4d4f',
              borderRadius: 8,
              colorBgContainer: '#111827',
              colorBgLayout: 'transparent',
              colorBgElevated: '#1a1f2e',
              colorBgSpotlight: '#1e293b',
              colorText: '#f1f5f9',
              colorTextSecondary: 'rgba(255, 255, 255, 0.65)',
              colorTextTertiary: 'rgba(255, 255, 255, 0.45)',
              colorTextQuaternary: 'rgba(255, 255, 255, 0.25)',
              colorBorder: 'rgba(255, 255, 255, 0.1)',
              colorBorderSecondary: 'rgba(255, 255, 255, 0.06)',
              colorSplit: 'rgba(255, 255, 255, 0.08)',
            },
            components: {
              Layout: {
                bodyBg: 'transparent',
                headerBg: 'transparent',
                headerHeight: 64,
                headerPadding: '0 24px',
                headerColor: '#fff',
                siderBg: 'transparent',
              },
              Button: {
                contentFontSizeLG: 16,
                controlHeightLG: 44,
              },
            },
          }}
        >
          <AntdApp>{children}</AntdApp>
        </ConfigProvider>
      </body>
    </html>
  );
}
