defmodule Hive.Swarm do
  @moduledoc """
  hiveswarm DHT integration for Hive.

  Provides DHT-based peer discovery: announce a writer core's replication
  endpoint into the Kademlia DHT so readers can find it and connect.

  ## Endpoint encoding

  The DHT key for a core's endpoint is:

      endpoint_key = Hiveswarm.Crypto.hash("hive-ep" <> discovery_key)

  The value is:

      <<port::16, host_len::8, host::binary>>

  PORT SOURCE: `Hive.Replication.Listener.port/0` — the Hive TCP listener's
  actual bound port. Never the hiveswarm `:port` env (that is the DHT RPC
  port, an unrelated socket).

  ## Inherited limitation

  hiveswarm DHT stores one value per key (last-writer-wins), so there is
  one discoverable endpoint per log at a time.
  """

  alias Hiveswarm.{Lookup, Store}
  alias Hiveswarm.RPC.Client, as: RPCClient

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

  @doc "DHT key for the endpoint record."
  def endpoint_key(dk) when is_binary(dk) do
    Hiveswarm.Crypto.hash("hive-ep" <> dk)
  end

  @doc """
  Announce a writer core's replication endpoint into the DHT.

  - Joins the hiveswarm topic for the core's discovery key.
  - Stores the endpoint record locally in `Hiveswarm.Store`.
  - Best-effort replication to k=5 DHT peers (errors ignored).
  - Starts a `Hive.Swarm.Announcer` under `Hive.AnnouncerSupervisor`
    to re-announce every 30 minutes. Idempotent: if an announcer for
    this discovery key is already running, it is left alone.

  Returns `:ok`.
  """
  def announce(core) when is_pid(core) do
    dk = Hive.discovery_key(core)
    Hiveswarm.join(topic(dk))
    do_put(dk)
    start_announcer(dk)

    :ok
  end

  @doc """
  Remove a core's announcement from the DHT.

  Stops the announcer GenServer and calls `Hiveswarm.leave/1`.
  The local `Hiveswarm.Store` entry is left in place (it expires via TTL).
  """
  def unannounce(core) when is_pid(core) do
    dk = Hive.discovery_key(core)
    stop_announcer(dk)
    Hiveswarm.leave(topic(dk))
    :ok
  end

  @doc """
  Look up the replication endpoint for a core or discovery key.

  Checks the local `Hiveswarm.Store` first; falls back to a DHT
  `find_value` lookup.

  Returns `{:ok, %{host: h, port: p}}` or `:not_found`.
  """
  def lookup(core_or_dk) when is_pid(core_or_dk) do
    lookup(Hive.discovery_key(core_or_dk))
  end

  def lookup(dk) when is_binary(dk) do
    ep_key = endpoint_key(dk)

    case Store.get(Hiveswarm.Store, ep_key) do
      {:ok, value} ->
        decode_endpoint(value)

      :not_found ->
        dht_lookup(ep_key)
    end
  end

  @doc """
  Connect a reader core to the writer's announced endpoint.

  Looks up the endpoint via the DHT, then calls `Hive.replicate/3`.

  Returns `{:ok, session_pid}` or `{:error, :not_found | term}`.
  """
  def connect(core) when is_pid(core) do
    dk = Hive.discovery_key(core)

    case lookup(dk) do
      {:ok, %{host: host, port: port}} ->
        Hive.replicate(core, host, port)

      :not_found ->
        {:error, :not_found}
    end
  end

  @doc false
  def do_put(dk) do
    ep_key = endpoint_key(dk)
    ep_value = encode_endpoint()
    Store.put(Hiveswarm.Store, ep_key, ep_value)
    do_remote_store(ep_key, ep_value)
    :ok
  end

  defp encode_endpoint do
    port = Hive.Replication.Listener.port()
    host = Application.get_env(:hiveswarm, :host, "127.0.0.1")
    host_bin = to_string(host)
    host_len = byte_size(host_bin)
    <<port::16, host_len::8, host_bin::binary>>
  end

  defp decode_endpoint(<<port::16, host_len::8, host::binary-size(host_len)>>) do
    {:ok, %{host: host, port: port}}
  end

  defp decode_endpoint(_), do: :not_found

  defp dht_lookup(ep_key) do
    transport = Application.get_env(:hiveswarm, :actual_transport)
    own_id = Application.get_env(:hiveswarm, :own_id)
    own_port = Application.get_env(:hiveswarm, :port, 0)
    rt = Hiveswarm.RoutingTable

    case Lookup.find_value(transport, own_id, own_port, rt, ep_key, k: 20, timeout: 5_000) do
      {:found, value} ->
        decode_endpoint(value)

      {:ok, {:contacts, _}} ->
        :not_found

      _ ->
        :not_found
    end
  end

  defp do_remote_store(key, value) do
    transport = Application.get_env(:hiveswarm, :actual_transport)
    own_id = Application.get_env(:hiveswarm, :own_id)
    own_port = Application.get_env(:hiveswarm, :port, 0)
    rt = Hiveswarm.RoutingTable

    case Lookup.find_node(transport, own_id, own_port, rt, key, k: 5, timeout: 3_000) do
      {:ok, contacts} ->
        for c <- contacts, c.token != nil and c.token != <<>> do
          peer = %{host: c.host, port: c.port}

          RPCClient.store(
            transport,
            own_id,
            own_port,
            peer,
            key,
            value,
            c.token,
            timeout: 3_000
          )
        end

      _ ->
        :ok
    end

    :ok
  end

  defp announcer_name(dk) do
    :"hive_swarm_announcer_#{Base.encode16(dk, case: :lower)}"
  end

  defp start_announcer(dk) do
    name = announcer_name(dk)

    case Process.whereis(name) do
      pid when is_pid(pid) ->
        :ok

      nil ->
        spec = %{
          id: name,
          start: {Hive.Swarm.Announcer, :start_link, [[discovery_key: dk, name: name]]},
          restart: :temporary
        }

        case DynamicSupervisor.start_child(Hive.AnnouncerSupervisor, spec) do
          {:ok, _pid} -> :ok
          {:error, {:already_started, _pid}} -> :ok
          {:error, reason} -> {:error, reason}
        end
    end
  end

  defp stop_announcer(dk) do
    name = announcer_name(dk)

    case Process.whereis(name) do
      nil -> :ok
      pid -> DynamicSupervisor.terminate_child(Hive.AnnouncerSupervisor, pid)
    end
  end
end
