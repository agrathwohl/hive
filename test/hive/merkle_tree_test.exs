defmodule Hive.MerkleTreeTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Hive.MerkleTree

  defp build_tree(blocks) do
    blocks
    |> Enum.with_index()
    |> Enum.reduce(%{}, fn {block, i}, node_map ->
      get_node = fn fi -> Map.fetch!(node_map, fi) end
      nodes = MerkleTree.nodes_for_append(i, block, get_node)
      Enum.into(nodes, node_map, fn {fi, size, hash} -> {fi, {size, hash}} end)
    end)
  end

  defp get_node_fn(node_map), do: fn fi -> Map.fetch!(node_map, fi) end

  property "every block verifies at every valid head length (append-only stability)" do
    check all(
            blocks <-
              list_of(binary(max_length: 512), min_length: 1, max_length: 64)
          ) do
      node_map = build_tree(blocks)
      n = length(blocks)
      get_node = get_node_fn(node_map)

      for i <- 0..(n - 1), l <- (i + 1)..n do
        rh = MerkleTree.root_hash(l, get_node)
        proof_nodes = MerkleTree.proof(i, l, get_node)
        block = Enum.at(blocks, i)
        assert {:ok, _verified} = MerkleTree.verify(i, block, proof_nodes, l, rh)
      end
    end
  end

  property "tampered block byte fails verification" do
    check all(
            blocks <-
              list_of(binary(min_length: 1, max_length: 512), min_length: 1, max_length: 32),
            i <- integer(0..0)
          ) do
      node_map = build_tree(blocks)
      n = length(blocks)
      get_node = get_node_fn(node_map)
      rh = MerkleTree.root_hash(n, get_node)
      proof_nodes = MerkleTree.proof(0, n, get_node)
      block = Enum.at(blocks, 0)

      <<first, rest::binary>> = block
      tampered = <<Bitwise.bxor(first, 0xFF), rest::binary>>

      assert {:error, :root_hash_mismatch} =
               MerkleTree.verify(0, tampered, proof_nodes, n, rh)
    end
  end

  property "tampered proof node hash fails verification" do
    check all(
            blocks <-
              list_of(binary(max_length: 512), min_length: 2, max_length: 32)
          ) do
      node_map = build_tree(blocks)
      n = length(blocks)
      get_node = get_node_fn(node_map)
      rh = MerkleTree.root_hash(n, get_node)
      proof_nodes = MerkleTree.proof(0, n, get_node)
      block = Enum.at(blocks, 0)

      case proof_nodes do
        [] ->
          :skip

        [{fi, size, <<byte, rest::binary>>} | tail] ->
          tampered_proof = [{fi, size, <<Bitwise.bxor(byte, 0xFF), rest::binary>>} | tail]

          assert {:error, _} =
                   MerkleTree.verify(0, block, tampered_proof, n, rh)
      end
    end
  end

  property "wrong length fails verification" do
    check all(
            blocks <-
              list_of(binary(max_length: 512), min_length: 2, max_length: 32)
          ) do
      node_map = build_tree(blocks)
      n = length(blocks)
      get_node = get_node_fn(node_map)
      rh = MerkleTree.root_hash(n, get_node)
      proof_nodes = MerkleTree.proof(0, n, get_node)
      block = Enum.at(blocks, 0)

      wrong_length = n + 1

      assert {:error, _} =
               MerkleTree.verify(0, block, proof_nodes, wrong_length, rh)
    end
  end

  test "verify_head accepts a properly signed head" do
    %{public_key: pub, secret_key: sec} = Hiveswarm.Crypto.generate_key_pair()
    root_hash = Hiveswarm.Crypto.hash("test-root")
    head = MerkleTree.sign_head(1, root_hash, pub, sec)
    assert :ok = MerkleTree.verify_head(head, pub)
  end

  test "verify_head rejects a bit-flipped signature" do
    %{public_key: pub, secret_key: sec} = Hiveswarm.Crypto.generate_key_pair()
    root_hash = Hiveswarm.Crypto.hash("test-root")
    head = MerkleTree.sign_head(1, root_hash, pub, sec)
    <<byte, rest::binary>> = head.signature
    bad_head = %{head | signature: <<Bitwise.bxor(byte, 0x01), rest::binary>>}
    assert {:error, :invalid_signature} = MerkleTree.verify_head(bad_head, pub)
  end

  test "single-block tree: leaf verifies at length 1" do
    block = "hello"
    node_map = build_tree([block])
    get_node = get_node_fn(node_map)
    rh = MerkleTree.root_hash(1, get_node)
    proof_nodes = MerkleTree.proof(0, 1, get_node)
    assert {:ok, verified} = MerkleTree.verify(0, block, proof_nodes, 1, rh)
    assert Enum.any?(verified, fn {fi, _, _} -> fi == 0 end)
  end

  test "leaf_hash domain separation from parent_hash" do
    data = "same"
    lh = MerkleTree.leaf_hash(data)
    ph = MerkleTree.parent_hash({4, lh}, {4, lh})
    refute lh == ph
  end

  test "root_hash of empty log is deterministic" do
    get_node = fn _fi -> raise "should not be called" end
    rh1 = MerkleTree.root_hash(0, get_node)
    rh2 = MerkleTree.root_hash(0, get_node)
    assert rh1 == rh2
    assert byte_size(rh1) == 32
  end

  test "nodes_for_append index 0 returns only the leaf" do
    leaf_h = MerkleTree.leaf_hash("a")
    get_node = fn _fi -> raise "should not be called for index 0" end
    nodes = MerkleTree.nodes_for_append(0, "a", get_node)
    assert [{0, 1, ^leaf_h}] = nodes
  end

  test "nodes_for_append index 1 completes the parent at flat index 1" do
    block_a = "a"
    block_b = "b"
    lh_a = MerkleTree.leaf_hash(block_a)
    lh_b = MerkleTree.leaf_hash(block_b)
    node_map = %{0 => {1, lh_a}}
    get_node = fn fi -> Map.fetch!(node_map, fi) end
    nodes = MerkleTree.nodes_for_append(1, block_b, get_node)
    fis = Enum.map(nodes, fn {fi, _, _} -> fi end)
    assert 2 in fis
    assert 1 in fis
    expected_parent = MerkleTree.parent_hash({1, lh_a}, {1, lh_b})
    {_, 2, parent_h} = List.keyfind(nodes, 1, 0)
    assert parent_h == expected_parent
  end

  test "sign_head and verify_head round-trip" do
    %{public_key: pub, secret_key: sec} = Hiveswarm.Crypto.generate_key_pair()
    rh = Hiveswarm.Crypto.hash("root")
    head = MerkleTree.sign_head(5, rh, pub, sec)
    assert head.length == 5
    assert head.root_hash == rh
    assert byte_size(head.signature) == 64
    assert :ok = MerkleTree.verify_head(head, pub)
  end

  test "verify returns error for index out of range" do
    assert {:error, :index_out_of_range} =
             MerkleTree.verify(5, "block", [], 3, <<0::256>>)
  end
end
