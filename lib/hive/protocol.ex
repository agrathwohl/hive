defmodule Hive.Protocol do
  @moduledoc """
  Protocol message types and encoding.

  Defines the Hive replication message structures and their compact binary
  serialisation format. Does NOT use `:erlang.term_to_binary`.

  Envelope: `<<version::8, type::8, payload::binary>>`

  Unknown version, unknown type, or malformed payload all return
  `{:error, :invalid}`. Trailing bytes after a well-formed payload are
  rejected as invalid.
  """

  @version 1

  @open_type 0x01
  @head_type 0x02
  @request_type 0x03
  @data_type 0x04
  @error_type 0x05

  # -- Structs --

  defmodule Open do
    @moduledoc false
    @type t :: %__MODULE__{discovery_key: <<_::256>>}
    defstruct [:discovery_key]
  end

  defmodule Head do
    @moduledoc false
    @type head_map :: %{
            length: non_neg_integer(),
            root_hash: <<_::256>>,
            signature: <<_::512>>
          }
    @type t :: %__MODULE__{head: nil | head_map()}
    defstruct [:head]
  end

  defmodule Request do
    @moduledoc false
    @type t :: %__MODULE__{index: non_neg_integer()}
    defstruct [:index]
  end

  defmodule Data do
    @moduledoc false
    @type node_entry :: {non_neg_integer(), non_neg_integer(), <<_::256>>}
    @type t :: %__MODULE__{index: non_neg_integer(), block: binary(), nodes: [node_entry()]}
    defstruct [:index, :block, nodes: []]
  end

  defmodule Error do
    @moduledoc false
    @type t :: %__MODULE__{code: non_neg_integer(), message: String.t()}
    defstruct [:code, message: ""]
  end

  # -- Encode --

  @spec encode(struct()) :: binary()

  def encode(%Open{discovery_key: dk}) do
    envelope(@open_type, <<dk::binary-size(32)>>)
  end

  def encode(%Head{head: nil}) do
    envelope(@head_type, <<0::8>>)
  end

  def encode(%Head{
        head: %{length: length, root_hash: root_hash, signature: signature}
      }) do
    envelope(
      @head_type,
      <<1::8, length::64, root_hash::binary-size(32), signature::binary-size(64)>>
    )
  end

  def encode(%Request{index: index}) do
    envelope(@request_type, <<index::64>>)
  end

  def encode(%Data{index: index, block: block, nodes: nodes}) do
    block_len = byte_size(block)
    node_count = length(nodes)

    nodes_bin =
      nodes
      |> Enum.map(fn {fi, size, hash} -> <<fi::64, size::64, hash::binary-size(32)>> end)
      |> IO.iodata_to_binary()

    envelope(
      @data_type,
      <<index::64, block_len::32, block::binary, node_count::16, nodes_bin::binary>>
    )
  end

  def encode(%Error{code: code, message: msg}) do
    msg_bin = msg || ""
    msg_len = byte_size(msg_bin)
    envelope(@error_type, <<code::16, msg_len::16, msg_bin::binary>>)
  end

  # -- Decode --

  @spec decode(binary()) :: {:ok, struct()} | {:error, :invalid}

  def decode(<<@version, type::8, payload::binary>>) do
    decode_type(type, payload)
  end

  def decode(_), do: {:error, :invalid}

  # -- Decode by type --

  defp decode_type(@open_type, <<dk::binary-size(32)>>) do
    {:ok, %Open{discovery_key: dk}}
  end

  defp decode_type(@head_type, <<0::8>>) do
    {:ok, %Head{head: nil}}
  end

  defp decode_type(
         @head_type,
         <<1::8, length::64, root_hash::binary-size(32), signature::binary-size(64)>>
       ) do
    {:ok, %Head{head: %{length: length, root_hash: root_hash, signature: signature}}}
  end

  defp decode_type(@request_type, <<index::64>>) do
    {:ok, %Request{index: index}}
  end

  defp decode_type(
         @data_type,
         <<index::64, block_len::32, block::binary-size(block_len), node_count::16,
           nodes_bin::binary>>
       ) do
    case decode_nodes(nodes_bin, node_count, []) do
      {:ok, nodes} -> {:ok, %Data{index: index, block: block, nodes: nodes}}
      err -> err
    end
  end

  defp decode_type(@error_type, <<code::16, msg_len::16, msg::binary-size(msg_len)>>) do
    {:ok, %Error{code: code, message: msg}}
  end

  defp decode_type(_type, _payload), do: {:error, :invalid}

  # -- Node list decoding --

  defp decode_nodes(<<>>, 0, acc), do: {:ok, Enum.reverse(acc)}
  defp decode_nodes(_, 0, _acc), do: {:error, :invalid}

  defp decode_nodes(
         <<flat_index::64, size::64, hash::binary-size(32), rest::binary>>,
         n,
         acc
       )
       when n > 0 do
    decode_nodes(rest, n - 1, [{flat_index, size, hash} | acc])
  end

  defp decode_nodes(_, n, _) when n > 0, do: {:error, :invalid}

  # -- Helpers --

  defp envelope(type, payload) do
    <<@version, type::8, payload::binary>>
  end
end
