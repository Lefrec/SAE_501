import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Very Good Trip | Plan your trips together",
  description:
    "Plan your trips together in real time. Prepare every step of your journey and your budget.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en">
      <body className="min-h-full flex flex-col">
        <main>{children}</main>
      </body>
    </html>
  );
}
