defmodule Hive.FlatTreeTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Hive.FlatTree

  describe "depth/1" do
    test "depth(0) == 0" do
      assert FlatTree.depth(0) == 0
    end

    test "depth(1) == 1" do
      assert FlatTree.depth(1) == 1
    end

    test "depth(3) == 2" do
      assert FlatTree.depth(3) == 2
    end

    test "depth(7) == 3" do
      assert FlatTree.depth(7) == 3
    end

    test "even numbers are leaves (depth 0)" do
      for i <- [0, 2, 4, 6, 8, 10] do
        assert FlatTree.depth(i) == 0
      end
    end
  end

  describe "offset/1" do
    test "offset(0) == 0" do
      assert FlatTree.offset(0) == 0
    end

    test "offset(1) == 0" do
      assert FlatTree.offset(1) == 0
    end

    test "offset(5) == 1" do
      assert FlatTree.offset(5) == 1
    end

    test "offset(2) == 1" do
      assert FlatTree.offset(2) == 1
    end

    test "offset(4) == 2" do
      assert FlatTree.offset(4) == 2
    end
  end

  describe "index/2" do
    test "index(0, 0) == 0" do
      assert FlatTree.index(0, 0) == 0
    end

    test "index(1, 0) == 1" do
      assert FlatTree.index(1, 0) == 1
    end

    test "index(0, 1) == 2" do
      assert FlatTree.index(0, 1) == 2
    end

    test "index(0, 2) == 4" do
      assert FlatTree.index(0, 2) == 4
    end

    test "index(1, 1) == 5" do
      assert FlatTree.index(1, 1) == 5
    end

    test "index(2, 0) == 3" do
      assert FlatTree.index(2, 0) == 3
    end
  end

  describe "spans/1" do
    test "spans(3) == {0, 6}" do
      assert FlatTree.spans(3) == {0, 6}
    end

    test "spans(1) == {0, 2}" do
      assert FlatTree.spans(1) == {0, 2}
    end

    test "spans(4) == {4, 4}" do
      assert FlatTree.spans(4) == {4, 4}
    end

    test "spans(0) == {0, 0}" do
      assert FlatTree.spans(0) == {0, 0}
    end

    test "spans(7) == {0, 14}" do
      assert FlatTree.spans(7) == {0, 14}
    end
  end

  describe "full_roots/1" do
    test "full_roots(0) == []" do
      assert FlatTree.full_roots(0) == []
    end

    test "full_roots(2) == [0]" do
      assert FlatTree.full_roots(2) == [0]
    end

    test "full_roots(4) == [1]" do
      assert FlatTree.full_roots(4) == [1]
    end

    test "full_roots(6) == [1, 4]" do
      assert FlatTree.full_roots(6) == [1, 4]
    end

    test "full_roots(8) == [3]" do
      assert FlatTree.full_roots(8) == [3]
    end

    test "full_roots(10) == [3, 8]" do
      assert FlatTree.full_roots(10) == [3, 8]
    end
  end

  describe "parent/1 and children/1" do
    test "parent(0) == 1" do
      assert FlatTree.parent(0) == 1
    end

    test "parent(2) == 1" do
      assert FlatTree.parent(2) == 1
    end

    test "parent(1) == 3" do
      assert FlatTree.parent(1) == 3
    end

    test "children(1) == {0, 2}" do
      assert FlatTree.children(1) == {0, 2}
    end

    test "children(3) == {1, 5}" do
      assert FlatTree.children(3) == {1, 5}
    end

    test "children(0) == :none" do
      assert FlatTree.children(0) == :none
    end
  end

  describe "sibling/1" do
    test "sibling(0) == 2" do
      assert FlatTree.sibling(0) == 2
    end

    test "sibling(2) == 0" do
      assert FlatTree.sibling(2) == 0
    end

    test "sibling(1) == 5" do
      assert FlatTree.sibling(1) == 5
    end

    test "sibling(5) == 1" do
      assert FlatTree.sibling(5) == 1
    end
  end

  describe "index/depth/offset round-trip" do
    property "index(depth(i), offset(i)) == i for i in 0..100_000" do
      check all(i <- integer(0..100_000)) do
        d = FlatTree.depth(i)
        o = FlatTree.offset(i)
        assert FlatTree.index(d, o) == i
      end
    end
  end

  describe "sibling involution" do
    property "sibling(sibling(i)) == i for i in 0..100_000" do
      check all(i <- integer(0..100_000)) do
        assert FlatTree.sibling(FlatTree.sibling(i)) == i
      end
    end
  end

  describe "parent/children round-trip" do
    property "children(parent(i)) contains i for i in 0..100_000" do
      check all(i <- integer(0..100_000)) do
        p = FlatTree.parent(i)
        {left, right} = FlatTree.children(p)
        assert left == i or right == i
      end
    end
  end

  describe "full_roots partition property" do
    property "full_roots(2n) spans partition exactly the leaves 0,2,...,2(n-1) left-to-right with strictly descending power-of-two leaf counts" do
      check all(n <- integer(1..1000)) do
        roots = FlatTree.full_roots(2 * n)

        leaf_ranges =
          Enum.map(roots, fn r ->
            {lo, hi} = FlatTree.spans(r)
            lo..hi//2
          end)

        expected_leaves = Enum.map(0..(n - 1), fn i -> 2 * i end)

        actual_leaves =
          leaf_ranges
          |> Enum.flat_map(&Enum.to_list/1)

        assert actual_leaves == expected_leaves

        leaf_counts = Enum.map(leaf_ranges, fn range -> Enum.count(range) end)

        Enum.each(leaf_counts, fn count ->
          assert count > 0 and Bitwise.band(count, count - 1) == 0,
                 "Expected power-of-two leaf count, got #{count}"
        end)

        Enum.zip(leaf_counts, tl(leaf_counts))
        |> Enum.each(fn {a, b} ->
          assert a > b, "Expected strictly descending leaf counts, got #{a} then #{b}"
        end)
      end
    end
  end
end
