defmodule Hive.Replication do
  @moduledoc false

  require Logger

  alias Hive.Protocol
  alias Hive.Core

  @frame_size_limit 2_097_152
  @recv_timeout 60_000
  @max_data_attempts 3

  def connect(core_pid, host, port, opts \\ []) do
    transport =
      Keyword.get(
        opts,
        :transport,
        Application.get_env(:hive, :transport, Hiveswarm.Transport.TcpNoise)
      )

    DynamicSupervisor.start_child(
      Hive.SessionSupervisor,
      {Task,
       fn ->
         case transport.connect(host, port) do
           {:ok, conn} ->
             run_initiator(conn, transport, core_pid)

           {:error, reason} ->
             Logger.warning("Replication connect failed: #{inspect(reason)}")
         end
       end}
    )
  end

  @doc "Handle an inbound connection (called from Listener Task — conn already accepted)."
  def handle_inbound(conn, transport) do
    case recv_frame(conn, transport) do
      {:ok, %Protocol.Open{discovery_key: dk}} ->
        case Hive.whereis(dk) do
          nil ->
            send_frame(conn, transport, %Protocol.Error{code: 404, message: "unknown core"})
            transport.close(conn)

          core_pid ->
            head = Core.head(core_pid)
            send_frame(conn, transport, %Protocol.Head{head: head})
            Core.attach_session(core_pid, self(), transport, conn)
            loop(conn, transport, core_pid, nil, 0)
        end

      {:ok, _other} ->
        transport.close(conn)

      {:error, reason} ->
        Logger.debug("Inbound handshake recv error: #{inspect(reason)}")
        transport.close(conn)
    end
  end

  defp run_initiator(conn, transport, core_pid) do
    dk = Hive.discovery_key(core_pid)
    send_frame(conn, transport, %Protocol.Open{discovery_key: dk})

    case recv_frame(conn, transport) do
      {:ok, %Protocol.Head{head: head}} ->
        if head, do: Core.adopt_head(core_pid, head)
        Core.attach_session(core_pid, self(), transport, conn)
        loop(conn, transport, core_pid, nil, 0)

      {:ok, %Protocol.Error{code: 404}} ->
        Logger.warning("Replication: remote does not have this core (404)")
        transport.close(conn)

      {:ok, _other} ->
        transport.close(conn)

      {:error, reason} ->
        Logger.debug("Outbound handshake recv error: #{inspect(reason)}")
        transport.close(conn)
    end
  end

  defp loop(conn, transport, core_pid, outstanding, attempts) do
    try do
      do_loop(conn, transport, core_pid, outstanding, attempts)
    catch
      :exit, _ ->
        transport.close(conn)
    end
  end

  defp do_loop(conn, transport, core_pid, outstanding, attempts) do
    length = Core.length(core_pid)
    head_length = Core.head_length(core_pid)

    outstanding = maybe_request(conn, transport, outstanding, length, head_length)

    case recv_frame(conn, transport, @recv_timeout) do
      {:ok, msg} ->
        handle_msg(msg, conn, transport, core_pid, outstanding, attempts)

      {:error, :timeout} ->
        if Core.head_length(core_pid) > Core.length(core_pid) and not is_nil(outstanding) do
          send_frame(conn, transport, %Protocol.Request{index: outstanding})
        end

        do_loop(conn, transport, core_pid, outstanding, attempts)

      {:error, reason} ->
        Logger.debug("Session recv error: #{inspect(reason)}")
        transport.close(conn)
    end
  end

  defp handle_msg(%Protocol.Head{head: nil}, conn, transport, core_pid, outstanding, _attempts) do
    loop(conn, transport, core_pid, outstanding, 0)
  end

  defp handle_msg(%Protocol.Head{head: head}, conn, transport, core_pid, outstanding, _attempts) do
    case Core.adopt_head(core_pid, head) do
      :adopted ->
        length = Core.length(core_pid)
        head_length = head.length

        if head_length > length do
          idx = length
          send_frame(conn, transport, %Protocol.Request{index: idx})
          loop(conn, transport, core_pid, idx, 0)
        else
          loop(conn, transport, core_pid, nil, 0)
        end

      _ ->
        loop(conn, transport, core_pid, outstanding, 0)
    end
  end

  defp handle_msg(%Protocol.Request{index: idx}, conn, transport, core_pid, outstanding, attempts) do
    length = Core.length(core_pid)

    if idx < length do
      case Core.proof(core_pid, idx) do
        {:ok, block, nodes} ->
          send_frame(conn, transport, %Protocol.Data{index: idx, block: block, nodes: nodes})

        {:error, _} ->
          send_frame(conn, transport, %Protocol.Error{code: 416, message: "out of range"})
      end
    else
      send_frame(conn, transport, %Protocol.Error{code: 416, message: "out of range"})
    end

    loop(conn, transport, core_pid, outstanding, attempts)
  end

  defp handle_msg(
         %Protocol.Data{index: idx, block: block, nodes: nodes},
         conn,
         transport,
         core_pid,
         _outstanding,
         attempts
       ) do
    head = Core.head(core_pid)

    case Core.insert_verified(core_pid, idx, block, nodes, head) do
      {:ok, new_length} ->
        head_length = Core.head_length(core_pid)

        if head_length > new_length do
          send_frame(conn, transport, %Protocol.Request{index: new_length})
          loop(conn, transport, core_pid, new_length, 0)
        else
          loop(conn, transport, core_pid, nil, 0)
        end

      {:error, reason} ->
        Logger.debug("insert_verified failed for index #{idx}: #{inspect(reason)}")
        new_attempts = attempts + 1

        if new_attempts >= @max_data_attempts do
          Logger.warning("Giving up on index #{idx} after #{new_attempts} failures")
          transport.close(conn)
        else
          send_frame(conn, transport, %Protocol.Request{index: idx})
          loop(conn, transport, core_pid, idx, new_attempts)
        end
    end
  end

  defp handle_msg(%Protocol.Error{code: 404}, conn, transport, _core_pid, _outstanding, _attempts) do
    Logger.warning("Replication session got 404 from peer")
    transport.close(conn)
  end

  defp handle_msg(
         %Protocol.Error{code: code, message: msg},
         conn,
         transport,
         core_pid,
         outstanding,
         attempts
       ) do
    Logger.debug("Replication session got error #{code}: #{msg}")
    loop(conn, transport, core_pid, outstanding, attempts)
  end

  defp maybe_request(conn, transport, nil, length, head_length) when head_length > length do
    send_frame(conn, transport, %Protocol.Request{index: length})
    length
  end

  defp maybe_request(_conn, _transport, outstanding, _length, _head_length), do: outstanding

  defp recv_frame(conn, transport, timeout \\ @recv_timeout) do
    case transport.recv(conn, timeout) do
      {:ok, data} when byte_size(data) > @frame_size_limit ->
        {:error, :frame_too_large}

      {:ok, data} ->
        Protocol.decode(data)

      {:error, _} = err ->
        err
    end
  end

  defp send_frame(conn, transport, msg) do
    transport.send(conn, Protocol.encode(msg))
  end
end
