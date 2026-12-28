# tree rewriting and equality

import collections
from lark import Lark, Transformer, v_args

# node - fully specified labelled node
# list - fully specified list node
# sublist - any list containing this subsequence
# wildcard - any tree

# node matches node
# list matches list
# sublist matches list or sublist
# wildcard matches tree, list, sublist, or wildcard

# wildcard and sublist save data in the groups argument to reconstruct with the same kind of item

# .match(root: Tree, groups?: dict[key: MatchData]) -> dict[key: MatchData]?
# treats `self` as a pattern and attempts to match it against `root`
# returns the match data if there was a successful match, otherwise None
# the groups argument is for internal use; there are no guarantees on its value if the pattern does not match

# .substitute(groups: dict[key: MatchData]) -> Tree
# takes `groups` returned by .match(), replaces wildcards under this node with the data in `groups` and returns the modified tree
# does not modify `self`

# .walk() -> *(Path, Tree)
# returns an iterator over all nodes in the tree

# .at(path: Path, f: Tree -> Tree) -> Tree
# replaces a subtree at a certain path using a function
# returns the modified tree
# does not modify `self`

# .map(f: Tree -> Tree) -> Self
# applies a function to each of a node's direct children
# returns the modified tree
# does not modify `self`

# syntax
# node: IDENT ( tree* ) | IDENT
# list: [ tree* ]
# sublist: $ IDENT { tree* }
# wildcard: $ IDENT

import functools

def wrap_match(f):
	@functools.wraps(f)
	def new_f(self, root, groups = None):
		if groups is None:
			groups = {}
		return f(self, root, groups)
	return new_f

def try_add_group(groups, key, value):
	if key in groups:
		if groups[key] != value:
			return None
	else:
		groups[key] = value
	return groups

class Node(collections.namedtuple('Node', ['kind', 'children'])):
	@wrap_match
	def match(self, root, groups):
		if not isinstance(root, Node):
			return None
		if self.kind != root.kind:
			return None
		if len(self.children) != len(root.children):
			return None
		if all(mc.match(c, groups) is not None for mc,c in zip(self.children, root.children)):
			return groups
		return None

	def substitute(self, groups):
		return self.map(lambda c: c.substitute(groups))

	def walk(self):
		yield (), self
		for i,c in enumerate(self.children):
			for path,c in c.walk():
				yield (i,) + path, c

	def at(self, path, f):
		if len(path) == 0:
			return f(self)
		else:
			return Node(self.kind, tuple(c.at(f, path[1:]) if i == path[0] else c for i,c in enumerate(self.children)))

	def map(self, f):
		return Node(self.kind, tuple(map(f, self.children)))

	def __str__(self):
		return '\n'.join((str(self.kind), *map(str, self.children))).replace('\n', '\n|')

class List(collections.namedtuple('List', ['children'])):
	@wrap_match
	def match(self, root, groups):
		if not isinstance(root, List):
			return None
		if len(self.children) != len(root.children):
			return None
		if all(mc.match(c, groups) is not None for mc,c in zip(self.children, root.children)):
			return groups
		return None

	def substitute(self, groups):
		return self.map(lambda c: c.substitute(groups))

	def walk(self):
		yield (), self
		for i,c in enumerate(self.children):
			for path,c in c.walk():
				yield (i,) + path, c

	def at(self, path, f):
		if len(path) == 0:
			return f(self)
		else:
			return List(tuple(c.at(f, path[1:]) if i == path[0] else c for i,c in enumerate(self.children)))

	def map(self, f):
		return List(tuple(map(f, self.children)))

	def __str__(self):
		return '\n'.join(('[', *map(str, self.children))).replace('\n', '\n|') + '\n]'

class SubList(collections.namedtuple('SubList', ['key', 'children'])):
	@wrap_match
	def match(self, root, groups):
		if isinstance(root, List):
			constructor = List
		elif isinstance(root, SubList):
			constructor = lambda children: SubList(root.key, children)
		else:
			return None
		for i in range(len(root.children) - len(self.children) + 1):
			if all(mc.match(c, groups) is not None for mc,c in zip(self.children, root.children[i:i + len(self.children)])):
				return try_add_group(groups, self.key, (constructor, root.children[:i], root.children[i + len(self.children):]))
		return None

	def substitute(self, groups):
		if self.key in groups:
			constructor,before,after = groups[self.key]
			return constructor(before + tuple(c.substitute(groups) for c in self.children) + after)
		return self

	def walk(self):
		yield (), self
		for i,c in enumerate(self.children):
			for path,c in c.walk():
				yield (i,) + path, c

	def at(self, path, f):
		if len(path) == 0:
			return f(self)
		else:
			return SubList(self.key, tuple(c.at(f, path[1:]) if i == path[0] else c for i,c in enumerate(self.children)))

	def map(self, f):
		return SubList(self.key, tuple(map(f, self.children)))

	def __str__(self):
		return '\n'.join((f'[ ${self.key}', '*', *map(str, self.children), '*')).replace('\n', '\n|') + '\n]'

class Wild(collections.namedtuple('Wild', ['key'])):
	@wrap_match
	def match(self, root, groups):
		return try_add_group(groups, self.key, WildMatch(root))

	def substitute(self, groups):
		if self.key in groups:
			return groups[self.key]
		return self

	def walk(self):
		yield (), self

	def at(self, path, f):
		if len(path) == 0:
			return f(self)
		assert False

	def map(self, f):
		return self

	def __str__(self):
		return f'${self.key}'

def find_match(pattern, tree):
	for path,x in tree.walk():
		groups = pattern.match(x)
		if groups is not None:
			return path, groups
	return None

def find_all(pattern, tree):
	matches = []
	for path,x in tree.walk():
		groups = pattern.match(x)
		if groups is not None:
			matches.append((path, groups))
	return matches

def substitute_all(pattern, replacement, tree):
	tree = tree.map(lambda c: substitute_all(pattern, replacement, c))
	groups = pattern.match(tree)
	if groups is not None:
		return replacement.substitute(groups)
	return tree

tree_grammar = r"""
	?start: tree

	?tree: node | node_childless | list | sublist | wildcard

	node: IDENT "(" tree* ")"
	node_childless: IDENT
	list: "[" tree* "]"
	sublist: "$" IDENT "{" tree* "}"
	wildcard: "$" IDENT

	IDENT: /[^][(){}$\s]+/
	%import common.CNAME
	%import common.WS

	%ignore WS
"""

class TreeTransformer(Transformer):
	@v_args(inline=True)
	def node(self, name, *children):
		return Node(str(name), tuple(children))

	@v_args(inline=True)
	def node_childless(self, name):
		return Node(str(name), ())

	@v_args(inline=True)
	def list(self, *children):
		return List(tuple(children))

	@v_args(inline=True)
	def sublist(self, key, *children):
		return SubList(str(key), tuple(children))

	@v_args(inline=True)
	def wildcard(self, key):
		return Wild(str(key))

parser = Lark(tree_grammar, parser='lalr',
				   lexer='basic',
				   propagate_positions=False,
				   maybe_placeholders=False,
				   transformer=TreeTransformer())

parse_tree = parser.parse

if __name__ == '__main__':
	tree = parse_tree("a ([+ 3 4])")
	pattern = parse_tree("$A {+}")
	replacement = parse_tree("$A {}")

	print(tree)
	print()
	print(pattern)
	print()
	print(replacement)
	print()
	print(pattern.match(tree))
	print()
	print(substitute_all(pattern, replacement, tree))
	print()
