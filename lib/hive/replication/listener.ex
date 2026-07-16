defmodule Hive.Replication.Listener do
  @moduledoc """
  GenServer that listens for inbound replication connections.

  Each accepted connection is handled in its own Task; the Task performs
  transport.accept AND the entire session loop (ownership invariant: the
  socket/Agent is created and lives inside the Task process).
  """

  use GenServer

  require Logger

  def start_link(opts \\ []) do
    transport =
      Keyword.get(
        opts,
        :transport,
        Application.get_env(:hive, :transport, Hiveswarm.Transport.TcpNoise)
      )

    port = Keyword.get(opts, :port, Application.get_env(:hive, :port, 0))
    name = Keyword.get(opts, :name, __MODULE__)

    GenServer.start_link(__MODULE__, %{transport: transport, port: port}, name: name)
  end

  @doc "Return the bound port of the listen socket."
  def port(name \\ __MODULE__) do
    GenServer.call(name, :port)
  end

  # Socket-level cap: frames above this are refused by gen_tcp before any
  # allocation (2 MiB app frame limit + AEAD tag/framing slack).
  @packet_size_cap 2_098_176

  @impl true
  def init(%{transport: transport, port: port}) do
    case transport.listen(port, tcp_opts: [packet_size: @packet_size_cap]) do
      {:ok, listener} ->
        send(self(), :accept)
        {:ok, %{transport: transport, listener: listener}}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl true
  def handle_info(:accept, state) do
    server = self()
    transport = state.transport
    listener = state.listener

    # Each session Task owns its own connection: accept MUST happen inside
    # the Task so that TcpNoise Agents link to the Task, and TcpPlain
    # socket ownership follows the Task process. Sessions run under
    # Hive.SessionSupervisor, whose max_children bounds inbound load.
    child = {Task, fn -> accept_and_handle(server, transport, listener) end}

    case DynamicSupervisor.start_child(Hive.SessionSupervisor, child) do
      {:ok, _pid} ->
        :ok

      {:error, :max_children} ->
        Process.send_after(server, :accept, 100)

      {:error, reason} ->
        Logger.debug("Listener session start error: #{inspect(reason)}")
        Process.send_after(server, :accept, 100)
    end

    {:noreply, state}
  end

  def handle_info(_, state), do: {:noreply, state}

  defp accept_and_handle(server, transport, listener) do
    case transport.accept(listener) do
      {:ok, conn, _peer_info} ->
        # Re-arm immediately so the next connection can be accepted
        # while this Task runs the persistent session loop.
        send(server, :accept)
        Hive.Replication.handle_inbound(conn, transport)

      {:error, reason} ->
        Logger.debug("Listener accept error: #{inspect(reason)}")
        send(server, :accept)
    end
  end

  @impl true
  def handle_call(:port, _from, state) do
    {:ok, port} = :inet.port(state.listener)
    {:reply, port, state}
  end
end
