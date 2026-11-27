defmodule Hive.ProtocolTest do
  use ExUnit.Case, async: true

  alias Hive.Protocol
  alias Hive.Protocol.{Open, Head, Request, Data, Error}

  @dk :crypto.strong_rand_bytes(32)
  @root_hash :crypto.strong_rand_bytes(32)
  @signature :crypto.strong_rand_bytes(64)

  # -- Round-trip tests --

  describe "Open" do
    test "encode/decode round-trip" do
      msg = %Open{discovery_key: @dk}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end
  end

  describe "Head with nil head" do
    test "encode/decode round-trip" do
      msg = %Head{head: nil}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end
  end

  describe "Head with non-nil head" do
    test "encode/decode round-trip" do
      head_map = %{length: 42, root_hash: @root_hash, signature: @signature}
      msg = %Head{head: head_map}
      assert {:ok, decoded} = msg |> Protocol.encode() |> Protocol.decode()
      assert decoded.head.length == 42
      assert decoded.head.root_hash == @root_hash
      assert decoded.head.signature == @signature
    end

    test "length zero round-trip" do
      head_map = %{length: 0, root_hash: @root_hash, signature: @signature}
      msg = %Head{head: head_map}
      assert {:ok, decoded} = msg |> Protocol.encode() |> Protocol.decode()
      assert decoded.head.length == 0
    end

    test "large length round-trip" do
      head_map = %{length: 0xFFFFFFFFFFFFFFFF, root_hash: @root_hash, signature: @signature}
      msg = %Head{head: head_map}
      assert {:ok, decoded} = msg |> Protocol.encode() |> Protocol.decode()
      assert decoded.head.length == 0xFFFFFFFFFFFFFFFF
    end
  end

  describe "Request" do
    test "encode/decode round-trip" do
      msg = %Request{index: 0}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end

    test "large index round-trip" do
      msg = %Request{index: 0xFFFFFFFFFFFFFFFF}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end
  end

  describe "Data with zero nodes" do
    test "encode/decode round-trip with non-empty block" do
      msg = %Data{index: 7, block: "hello world", nodes: []}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end

    test "encode/decode round-trip with empty block" do
      msg = %Data{index: 0, block: <<>>, nodes: []}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end
  end

  describe "Data with nodes" do
    test "encode/decode round-trip with several nodes" do
      hash1 = :crypto.strong_rand_bytes(32)
      hash2 = :crypto.strong_rand_bytes(32)
      hash3 = :crypto.strong_rand_bytes(32)
      nodes = [{0, 5, hash1}, {2, 7, hash2}, {1, 12, hash3}]
      msg = %Data{index: 3, block: <<1, 2, 3, 4>>, nodes: nodes}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end

    test "encode/decode round-trip with single node" do
      hash = :crypto.strong_rand_bytes(32)
      msg = %Data{index: 0, block: <<"block data">>, nodes: [{0, 10, hash}]}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end

    test "flat_index is preserved per node" do
      hash = :crypto.strong_rand_bytes(32)
      nodes = [{999, 2 ** 40, hash}]
      msg = %Data{index: 5, block: <<>>, nodes: nodes}
      assert {:ok, decoded} = msg |> Protocol.encode() |> Protocol.decode()
      assert [{999, 1_099_511_627_776, ^hash}] = decoded.nodes
    end
  end

  describe "Error" do
    test "encode/decode round-trip with message" do
      msg = %Error{code: 404, message: "unknown core"}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end

    test "encode/decode round-trip with empty message" do
      msg = %Error{code: 400, message: ""}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end

    test "encode/decode round-trip with code 416" do
      msg = %Error{code: 416, message: "out of range"}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end

    test "encode/decode round-trip with utf8 message" do
      msg = %Error{code: 500, message: "héllo wörld"}
      assert {:ok, ^msg} = msg |> Protocol.encode() |> Protocol.decode()
    end
  end

  # -- Decode rejection tests --

  describe "decode rejects invalid input" do
    test "empty binary" do
      assert {:error, :invalid} = Protocol.decode(<<>>)
    end

    test "wrong version byte" do
      assert {:error, :invalid} = Protocol.decode(<<2, 0x01, @dk::binary>>)
    end

    test "unknown type byte" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0xFF, @dk::binary>>)
    end

    test "unknown type byte zero" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x00, @dk::binary>>)
    end

    test "unknown type byte 0x06" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x06, @dk::binary>>)
    end
  end

  describe "decode rejects truncated Open payload" do
    test "missing discovery_key" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x01>>)
    end

    test "short discovery_key" do
      assert {:error, :invalid} =
               Protocol.decode(<<1, 0x01, :crypto.strong_rand_bytes(16)::binary>>)
    end
  end

  describe "decode rejects truncated Head payload" do
    test "empty payload" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x02>>)
    end

    test "flag byte 1 without length+root_hash+sig" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x02, 1::8>>)
    end

    test "flag byte 1 with partial length only" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x02, 1::8, 0::32>>)
    end

    test "flag byte 1 with length and root_hash but no signature" do
      assert {:error, :invalid} =
               Protocol.decode(<<1, 0x02, 1::8, 0::64, @root_hash::binary>>)
    end
  end

  describe "decode rejects truncated Request payload" do
    test "empty payload" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x03>>)
    end

    test "short index" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x03, 0::32>>)
    end
  end

  describe "decode rejects truncated Data payload" do
    test "empty payload" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x04>>)
    end

    test "index only" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x04, 0::64>>)
    end

    test "index + block_len but no block data" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x04, 0::64, 5::32>>)
    end

    test "block_len larger than available data" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x04, 0::64, 100::32, "hi"::binary>>)
    end

    test "missing node_count after block" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x04, 0::64, 2::32, "ab"::binary>>)
    end

    test "node_count present but nodes truncated" do
      assert {:error, :invalid} =
               Protocol.decode(<<1, 0x04, 0::64, 0::32, 1::16, 0::64>>)
    end
  end

  describe "decode rejects truncated Error payload" do
    test "empty payload" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x05>>)
    end

    test "code only no msg_len" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x05, 404::16>>)
    end

    test "msg_len larger than available data" do
      assert {:error, :invalid} = Protocol.decode(<<1, 0x05, 404::16, 10::16, "hi"::binary>>)
    end
  end

  describe "decode rejects trailing garbage" do
    test "Open with trailing byte" do
      valid = Protocol.encode(%Open{discovery_key: @dk})
      assert {:error, :invalid} = Protocol.decode(valid <> <<0>>)
    end

    test "Head nil with trailing byte" do
      valid = Protocol.encode(%Head{head: nil})
      assert {:error, :invalid} = Protocol.decode(valid <> <<0>>)
    end

    test "Head non-nil with trailing byte" do
      valid =
        Protocol.encode(%Head{head: %{length: 1, root_hash: @root_hash, signature: @signature}})

      assert {:error, :invalid} = Protocol.decode(valid <> <<0>>)
    end

    test "Request with trailing byte" do
      valid = Protocol.encode(%Request{index: 0})
      assert {:error, :invalid} = Protocol.decode(valid <> <<0>>)
    end

    test "Data with trailing byte" do
      valid = Protocol.encode(%Data{index: 0, block: <<>>, nodes: []})
      assert {:error, :invalid} = Protocol.decode(valid <> <<0>>)
    end

    test "Error with trailing byte" do
      valid = Protocol.encode(%Error{code: 400, message: "bad"})
      assert {:error, :invalid} = Protocol.decode(valid <> <<0>>)
    end
  end
end
