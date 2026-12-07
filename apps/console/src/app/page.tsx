import { redirect } from "next/navigation";

/** `/` redirects to the setup screen. */
export default function Home() {
  redirect("/setup");
}
