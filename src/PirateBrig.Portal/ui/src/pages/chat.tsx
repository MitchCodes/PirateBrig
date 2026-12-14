// Slack and Discord as places to approve agent requests (ADR 031).
import { useEffect, useState } from "react";
import { del, post, CHAT_KINDS, type ChatChannel } from "../api";
import { Badge, Callout, Card, Check, Confirm, Field, PageHeader, useAction, useUnsavedChanges, useLoad, useToast, type Tone } from "../ui";

const stateTone = (c: ChatChannel): Tone => (!c.configured || !c.enabled ? "muted" : c.state === "connected" ? "ok" : c.state === "failed" ? "bad" : "warn");
const stateText = (c: ChatChannel) => (!c.configured ? "Not set up" : !c.enabled ? "Off" : c.state === "connected" ? "Connected" : c.state === "failed" ? `Cannot connect${c.lastError ? ` (${c.lastError})` : ""}` : "Connecting");

function ChannelCard({ info, onChanged }: { info: ChatChannel; onChanged: () => Promise<void> }) {
  const meta = CHAT_KINDS[info.kind];
  const act = useAction();
  const toast = useToast();
  const [enabled, setEnabled] = useState(info.enabled);
  const [channel, setChannel] = useState(info.channel ?? "");
  const [approvers, setApprovers] = useState(info.approvers.join("\n"));
  const [maxRisk, setMaxRisk] = useState(info.maxRisk || "write");
  const [standing, setStanding] = useState(info.standing ?? false);
  const [botToken, setBotToken] = useState("");
  const [appToken, setAppToken] = useState("");
  const [removing, setRemoving] = useState(false);
  const [tested, setTested] = useState<{ ok: boolean; detail: string } | null>(null);
  useEffect(() => { setEnabled(info.enabled); setChannel(info.channel ?? ""); setApprovers(info.approvers.join("\n")); setMaxRisk(info.maxRisk || "write"); setStanding(info.standing ?? false); }, [info.enabled, info.channel, info.approvers.join("\n"), info.maxRisk, info.standing]);

  const slack = info.kind === "slack";
  const needsTokens = !info.configured;
  const list = approvers.split(/[\s,]+/).filter(Boolean);
  const ready = channel.trim() !== "" && (!needsTokens || (botToken.trim() !== "" && (!slack || appToken.trim() !== "")));

  const dirty = channel !== (info.channel ?? "") || approvers !== info.approvers.join("\n") || enabled !== info.enabled || maxRisk !== (info.maxRisk || "write") || standing !== (info.standing ?? false) || !!botToken || !!appToken;
  const clearDirty = useUnsavedChanges(dirty);
  const save = () => act.run("Save " + meta.title, async () => {
    const r = await post(`/chat/${info.kind}`, { enabled, channel: channel.trim(), botToken: botToken.trim() || null, appToken: appToken.trim() || null, approvers: list, maxRisk, standing: slack ? false : standing });
    // The tokens are cleared from the page as soon as the broker has them.
    if (r.ok) { setBotToken(""); setAppToken(""); setTested(null); }
    return r;
  }, async () => { clearDirty(); await onChanged(); });

  return (
    <Card title={<>{meta.title} <Badge tone={stateTone(info)}>{stateText(info)}</Badge></>}>
      {slack
        ? <p className="muted">PirateBrig connects out to Slack with Socket Mode, so no port is opened. Create a Slack app, turn on Socket Mode and Interactivity, give the bot the <code>chat:write</code> scope, invite it to the channel, and paste the bot token and the app-level token (with <code>connections:write</code>) below.</p>
        : <p className="muted">PirateBrig connects out to Discord's gateway, so no port is opened. Create a bot, give it permission to send messages in the channel, and paste its token below. No privileged intents are needed.</p>}
      <div className="grid">
        <Field label="Bot token" hint={info.hasBotToken ? "A token is stored. Leave empty to keep it." : slack ? "Starts with xoxb-." : "Shown once in the developer portal."}>
          <input aria-label={`${meta.title} bot token`} type="password" autoComplete="off" spellCheck={false} value={botToken} onChange={e => setBotToken(e.target.value)} placeholder={info.hasBotToken ? "stored, encrypted" : ""} />
        </Field>
        {slack && (
          <Field label="App-level token" hint={info.hasAppToken ? "A token is stored. Leave empty to keep it." : "Starts with xapp-."}>
            <input aria-label="Slack app-level token" type="password" autoComplete="off" spellCheck={false} value={appToken} onChange={e => setAppToken(e.target.value)} placeholder={info.hasAppToken ? "stored, encrypted" : ""} />
          </Field>
        )}
        <Field label="Channel" hint={meta.channelHint}>
          <input aria-label={`${meta.title} channel`} spellCheck={false} value={channel} onChange={e => setChannel(e.target.value)} placeholder={meta.example} />
        </Field>
        <Field label="What chat may decide" hint={maxRisk === "destructive" || maxRisk === "unbounded" ? "Above reads and writes, a request only gets buttons when the whole request fits in the message. The message then shows it exactly, and that text is sent to " + meta.title + "." : "Anything above this is announced without buttons and decided here."}>
          <select aria-label={`${meta.title} risk cap`} value={maxRisk} onChange={e => setMaxRisk(e.target.value)}>
            <option value="read">Reads only</option>
            <option value="write">Reads and writes</option>
            <option value="destructive">Also changes that can destroy things (deleting files, removing containers)</option>
            <option value="unbounded">Everything, including commands an agent types (ssh_exec)</option>
          </select>
        </Field>
      </div>
      <Field label="People who may approve" hint={meta.userHint + " Leave empty and requests are announced but nobody can approve from chat."}>
        <textarea aria-label={`${meta.title} approvers`} className="rules" rows={3} spellCheck={false} value={approvers} onChange={e => setApprovers(e.target.value)} placeholder="one ID per line" />
      </Field>
      {!slack && (
        <Check checked={standing} onChange={setStanding}>Also offer the lasting choices as buttons: always allow exactly this, and allow anything on the connection for 1, 4 or 24 hours (never for a connection set to Review)</Check>
      )}
      <Check checked={enabled} onChange={setEnabled}>Switched on</Check>
      <div className="row">
        <button className="btn primary" disabled={act.busy || !ready} onClick={save}>Save</button>
        <button className="btn secondary" disabled={act.busy || !info.configured} onClick={() => act.run("Test " + meta.title, async () => { const r = await post<{ ok: boolean; detail: string }>(`/chat/${info.kind}/test`); if (r.ok) setTested(r.data); return r; })}>Test</button>
        {info.configured && <button className="btn ghost" disabled={act.busy} onClick={() => setRemoving(true)}>Remove</button>}
      </div>
      {tested && <Callout tone={tested.ok ? "info" : "danger"} title={tested.ok ? "Works" : "Did not work"}>{tested.ok ? tested.detail : `The service answered: ${tested.detail}. Check the tokens, the channel ID and that the bot was added to the channel.`}</Callout>}
      {removing && (
        <Confirm title={`Remove ${meta.title}`} confirmLabel="Remove" danger busy={act.busy} onCancel={() => setRemoving(false)}
          onConfirm={() => act.run("Remove " + meta.title, async () => { const r = await del(`/chat/${info.kind}`); if (r.ok) { setRemoving(false); toast(true, `${meta.title} removed.`); } return r; }, onChanged)}>
          The stored tokens are deleted and the connection stops. Requests can still be approved here.
        </Confirm>
      )}
    </Card>
  );
}

export function ChatChannelsPage() {
  const list = useLoad<ChatChannel[]>("/chat", d => d.channels ?? [], []);
  // The connection state changes on its own; keep it current while the page is open.
  const reload = list.reload;
  useEffect(() => { const t = setInterval(() => { void reload(); }, 5000); return () => clearInterval(t); }, [reload]);
  return (
    <>
      <PageHeader title="Approval channels" lead="Get agent requests in Slack or Discord and approve them with a button. The portal always works too."
        back={{ label: "Approvals", onClick: () => { location.hash = "#/approvals"; } }} />
      <Callout tone="info" title="How this stays safe">
        Only the people you list can approve, and only from the channel you name. A button works once, for the exact request it was posted for, and is checked against the stored request. Slack can approve once or refuse. Discord can also, if you switch it on, make a lasting rule or open a time window, as the portal does; a pattern rule always needs the portal. What chat may decide is yours to set for each channel, and the default stays at reads and writes. The tokens are stored encrypted and must differ from any token an agent can use through a connection.
      </Callout>
      {list.error && <Callout tone="danger">{list.error}</Callout>}
      {list.data.map(c => <ChannelCard key={c.kind + (c.configured ? "1" : "0")} info={c} onChanged={reload} />)}
    </>
  );
}
