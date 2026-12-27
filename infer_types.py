# resolve types for a tree structure

# it's like taking names and returning typed names

# so types
# each one is just a name

# each node identifier has a set of overloads
# like 1 can be 1: int or 1: real

# how do i resolve types?
# at each node:
#   find all possible types for its children (with wildcards?)
#   check which ones match each other and itself
# huh this is like the protoflux type inference code i was working on
# perhaps it will be useful

# unification (i like this word)

# let's start with no wildcards though

# infer_types(tree: Tree) -> *(Tree, Type, WildcardData)
# specifies each node

import itertools
import collections

import rewrite

def can_unify(datas):
	assert all(data == True for data in datas)
	return True

types = {
	'3': [('int', ())],
	'4': [('int', ())],
	'+': [('int', ('int', 'int'))],
}


class TypedName(collections.namedtuple('TypedName', ['kind', 'type'])):
	pass

class ListType(collections.namedtuple('ListType', ['types'])):
	pass

def infer_types(tree):
	if isinstance(tree, rewrite.Node):
		if len(tree.children) > 0:
			for childinfos in itertools.product(*[infer_types(c) for c in tree.children]):
				childs,ctypes,datas = zip(*childinfos)
				data = can_unify(datas)
				if data is not None:
					for nodetype,childtypes in types[tree.kind]:
						if childtypes == ctypes:
							yield rewrite.Node(TypedName(tree.kind, nodetype), childs), nodetype, data
		else:
			for nodetype,childtypes in types[tree.kind]:
				if childtypes == ():
					yield rewrite.Node(TypedName(tree.kind, nodetype), ()), nodetype, True
	elif isinstance(tree, rewrite.List):
		for childinfos in itertools.product(*[infer_types(c) for c in tree.children]):
			childs,ctypes,datas = zip(*childinfos)
			data = can_unify(datas)
			if data is not None:
				yield rewrite.List(childs), ListType(ctypes), data
	else:
		assert False

if __name__ == '__main__':
	tree = rewrite.parse_tree("+ (3 4)")

	print(tree)
	print()
	print([*infer_types(tree)])