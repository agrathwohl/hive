defmodule Hive.Swarm do
  @moduledoc """
  hiveswarm DHT integration for Hive.

  Provides BEP5-style multi-peer topic discovery: announce a writer core's
  replication endpoint into the Kademlia DHT so readers can find it and
  connect. Multiple peers may announce the same topic; `lookup/1` returns
  all of them.

  Hiveswarm's own 15-minute reannounce loop keeps announcements alive —
  Hive needs no separate timer.
  """

  @doc """
  Hex-encoded discovery key used as the hiveswarm topic string.
  Accepts a core pid or a raw discovery key binary.
  """
  def topic(core_or_dk) when is_pid(core_or_dk) do
    topic(Hive.discovery_key(core_or_dk))
  end

  def topic(dk) when is_binary(dk) do
    Base.encode16(dk, case: :lower)
  end

  @doc """
  Announce a writer core's replication endpoint into the DHT.

  Calls `Hiveswarm.Discovery.announce/3` with the core's topic and the
  Hive replication listener's bound port. Hiveswarm's 15-minute reannounce
  loop handles refresh — no separate Hive timer is needed.

  Returns `:ok`.
  """
  def announce(core) when is_pid(core) do
    dk = Hive.discovery_key(core)

    Hiveswarm.Discovery.announce(Hiveswarm.Discovery, topic(dk),
      port: Hive.Replication.Listener.port()
    )
  end

  @doc """
  Remove a core's announcement from the DHT.

  Calls `Hiveswarm.Discovery.unannounce/2`. Remote entries on other nodes
  persist until their TTL (~45 min) expires.
  """
  def unannounce(core) when is_pid(core) do
    dk = Hive.discovery_key(core)
    Hiveswarm.Discovery.unannounce(Hiveswarm.Discovery, topic(dk))
  end

  @doc """
  Look up replication endpoints for a core or discovery key.

  Returns `{:ok, [%{node_id: _, host: _, port: _}]}` (one entry per
  announcing peer) or `:not_found` when no peers are registered.
  """
  def lookup(core_or_dk) when is_pid(core_or_dk) do
    lookup(Hive.discovery_key(core_or_dk))
  end

  def lookup(dk) when is_binary(dk) do
    case Hiveswarm.Discovery.lookup(Hiveswarm.Discovery, topic(dk)) do
      [] -> :not_found
      peers -> {:ok, peers}
    end
  end

  @doc """
  Connect a reader core to all announced writer endpoints.

  Looks up all endpoints via the DHT and fans out `Hive.replicate/3` to
  every one of them. Returns `{:ok, [session_pid]}` (one pid per endpoint,
  in spawn order) or `{:error, :not_found}` when no endpoints are known.

  Note: `Hive.replicate/3` returns `{:ok, pid}` the instant the Task is
  spawned — it is not a liveness signal. Transport connect and handshake
  run asynchronously inside the Task; a dead endpoint simply logs a warning
  and the Task exits. Duplicate or self-sessions are harmless. Endpoints that
  fail to start a session (e.g. the session supervisor is at capacity) are
  skipped rather than crashing the fan-out.
  """
  def connect(core) when is_pid(core) do
    dk = Hive.discovery_key(core)

    case lookup(dk) do
      {:ok, peers} ->
        pids =
          for %{host: host, port: port} <- peers,
              {:ok, pid} <- [Hive.replicate(core, host, port)],
              do: pid

        {:ok, pids}

      :not_found ->
        {:error, :not_found}
    end
  end
end
