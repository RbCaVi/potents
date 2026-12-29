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

# infer_types(tree: Tree) -> *(Tree, dict[key: WildTypeData])
# specifies each node

import itertools
import functools
import collections

import rewrite

# WildCards
#   vars: dict[WildKey: TypeId]
#   types: dict[TypeId: WType]
# mapping of wildcards to types

# .unify(type_ids: *(TypeId, TypeId)) -> WildCards?
# each element of type_ids is a pair to unify
# overlapping unifies should be handled properly

# WildCards.merge(wilds1: WildCards, wilds2: WildCards) -> WildCards?
# combines two sets of wildcard type assignments,
# unifying repeated wildcard keys

# WType
# represents a type inside a WildCards
# is not recursive, instead referencing types by index in its parent WildCards instance
# for this reason, it should not be separated from said WildCards instance

# .rename(mapping: dict[TypeId: TypeId]) -> Self
# remap the direct id references from this type

# exact - exactly one type
# wild - any type

class WildCards(collections.namedtuple('WildCards', ['vars', 'types'])):
	__type_id_seq = itertools.count()

	def _new_type_id(self):
		return next(WildCards.__type_id_seq)

	def unify(self, type_ids):
		mapping = {}
		next_types = dict(self.types)
		#print('merge')
		type_ids = collections.deque((tid1, tid2, self._new_type_id()) for tid1,tid2 in type_ids)
		while len(type_ids) > 0:
			type_id1,type_id2,type_id3 = type_ids.popleft()
			#print(f'{type_id1} [{mapping.get(type_id1, type_id1)}] # {type_id2} [{mapping.get(type_id2, type_id2)}] -> {type_id3}')

			type_id1 = mapping.get(type_id1, type_id1)
			type_id2 = mapping.get(type_id2, type_id2)

			type3,extra = self.unify_type(next_types[type_id1], next_types[type_id2])
			if type3 is None:
				return None

			for ttt in extra: # tung tung tung sahur
				type_ids.append(ttt)

			mapping[type_id1] = type_id3
			mapping[type_id2] = type_id3

			del next_types[type_id1]
			if type_id1 != type_id2:
				del next_types[type_id2]
			next_types[type_id3] = type3

		while any(v in mapping for v in mapping.values()):
			mapping = {tid1: mapping.get(tid2, tid2) for tid1,tid2 in mapping.items()}

		next_types = {tid: t.rename(mapping) for tid,t in next_types.items()}

		next_vars = {k: mapping.get(tid, tid) for k,tid in self.vars.items()}

		return WildCards(next_vars, next_types)

	def unify_type(self, type1, type2):
		if isinstance(type1, WTypeWild):
			return type2, ()
		if isinstance(type2, WTypeWild):
			return type1, ()
		if type(type1) != type(type2):
			return None, ()
		match (type1, type2):
			case (WTypeExact(name1), WTypeExact(name2)):
				if name1 == name2:
					return WTypeExact(name1), ()
				return None, ()
			case (WTypeList(cs1), WTypeList(cs2)):
				if len(cs1) != len(cs2):
					return None, ()
				extra = ()
				cs = []
				for c1,c2 in zip(cs1, cs2):
					c,ex = self.unify_type(self.types[c1], self.types[c2])
					if c is None:
						return None, ()
					tid = self._new_type_id()
					cs.append(tid)
					extra += ((c1, c2, tid),) + ex
				if any(c is None for c in cs):
					return None, ()
				return WTypeList(tuple(cs)), extra
			case _:
				assert False

	@staticmethod
	def merge(wilds1, wilds2):
		if wilds1 is None or wilds2 is None:
			return None
		# merge the type and wildcard mappings of two WildCards instances
		# first put the types together, then unify repeated wildcard entries
		mapping1 = {tid: (0, tid) for tid,t in wilds1.types.items()}
		mapping2 = {tid: (1, tid) for tid,t in wilds2.types.items()}
		merged_types = {(i, tid): t.rename(mapping) for i,ts,mapping in [(0, wilds1.types, mapping1), (1, wilds2.types, mapping2)] for tid,t in ts.items()}

		merged_vars = {k: mapping1.get(tid, tid) for k,tid in wilds1.vars.items()}
		unifies = []
		for k,tid in wilds2.vars.items():
			if k not in merged_vars:
				merged_vars[k] = mapping2.get(tid, tid)
			else:
				unifies.append((merged_vars[k], mapping2.get(tid, tid)))

		return WildCards(merged_vars, merged_types).unify(unifies)

	def _flatten_type(self, type): # -> *WType
		match type:
			case WTypeExact(name):
				yield self._new_type_id(), type # assuming its references came from this instance
			case WTypeWild(key):
				yield self._new_type_id(), type # assuming its references came from this instance
			case WTypeList(children):
				yield self._new_type_id(), type # assuming its references came from this instance
			case TypeExact(name):
				yield self._new_type_id(), WTypeExact(name)
			case TypeWild(key):
				yield self._new_type_id(), WTypeWild(key)
			case TypeList(children):
				cids = []
				for type in children:
					it = self._flatten_type(type)
					tid,wtype = next(it)
					yield tid, wtype
					cids.append(tid)
					for tid,wtype in it:
						yield tid, wtype
				yield self._new_type_id(), WTypeList(cids)
			case _:
				assert False

	def add_types(self, types):
		next_types = dict(self.types)
		tids = []
		for type in types:
			it = self._flatten_type(type)
			tid,wtype = next(it)
			next_types[tid] = wtype
			tids.append(tid)
			for tid,wtype in it:
				next_types[tid] = wtype
		return WildCards(self.vars, next_types), tids

	def add_vars(self, vars):
		next_vars = dict(self.vars)
		for key,tid in vars:
			next_vars[key] = tid
		return WildCards(next_vars, self.types)

	def rename_vars(self, vars):
		next_vars = dict(self.vars)
		for key1,key2 in vars:
			next_vars[key2] = next_vars[key1]
			del next_vars[key1]
		return WildCards(next_vars, self.types)

	def del_vars(self, vars):
		next_vars = dict(self.vars)
		for key in vars:
			del next_vars[key]
		return WildCards(next_vars, self.types)

	def get_var(self, var):
		return self._get_type(self.vars[var])

	def _get_type(self, tid):
		t = self.types[tid]
		match t:
			case WTypeExact(name):
				return TypeExact(name)
			case WTypeWild():
				return TypeWild(tid)
			case WTypeList(children):
				return TypeList([self._get_type(c) for c in children])
			case _:
				assert False

class WTypeExact(collections.namedtuple('WTypeExact', ['name'])):
	def rename(self, mapping):
		return self

class WTypeWild(collections.namedtuple('WTypeWild', ['key'])):
	def rename(self, mapping):
		return self

class WTypeList(collections.namedtuple('WTypeList', ['children'])):
	def rename(self, mapping):
		return WTypeList([mapping.get(cid, cid) for cid in self.children])

class TypeExact(collections.namedtuple('TypeExact', ['name'])):
	pass

class TypeWild(collections.namedtuple('TypeWild', ['key'])):
	pass

class TypeList(collections.namedtuple('TypeList', ['children'])):
	pass

types = {
	'3': [('int', ()), ('float', ())],
	'4': [('int', ()), ('float', ())],
	'+': [('int', ('int', 'int')), ('float', ('float', 'float'))],
	'@': [('$@', ('$@', '$@'))],
	'x': [('$x', ())],
	'y': [('$y', ())],
	'A': [('A', ())]
}

def type_from(s):
	if s[0] == '$':
		return TypeWild(s[1:])
	return TypeExact(s)

class TypedName(collections.namedtuple('TypedName', ['kind', 'type'])):
	def __str__(self):
		return f'{self.kind}:{self.type}'

class ListType(collections.namedtuple('ListType', ['types'])):
	pass

node_id_seq = itertools.count()

def infer_types(tree):
	if isinstance(tree, rewrite.Node):
		if len(tree.children) > 0:
			for childinfos in itertools.product(*[infer_types(c) for c in tree.children]):
				childs,wildss = zip(*childinfos)
				data = functools.reduce(WildCards.merge, (x.rename_vars([('__TOP__', ('__TOP__', i))]) for i,x in enumerate(wildss)), initial = WildCards({}, {}))
				if data is not None:
					for nodetype,childtypes in types[tree.kind]:
						if len(childtypes) != len(wildss):
							continue
						x = WildCards({}, {})
						ws = {}
						for t in set([*childtypes, nodetype]):
							x,(tid,) = x.add_types([type_from(t)])
							ws[t] = tid
						x = x.add_vars([(('__TOP__', i), ws[type]) for i,type in enumerate(childtypes)])
						x = x.add_vars([('__TOP__', ws[nodetype])])
						nid = next(node_id_seq)
						x = x.add_vars([(('__NODE__', nid), ws[nodetype])])
						xy = WildCards.merge(x, data)
						if xy is None:
							continue
						xy = xy.del_vars([('__TOP__', i) for i in range(len(wildss))])
						yield rewrite.Node(TypedName(tree.kind, nid), childs),  xy
		else:
			for nodetype,childtypes in types[tree.kind]:
				if childtypes == ():
					data,(tid,) = WildCards({}, {}).add_types([type_from(nodetype)])
					if nodetype[0] == '$':
						data = data.add_vars([(nodetype[1:], tid)])
					data = data.add_vars([('__TOP__', tid)])
					nid = next(node_id_seq)
					data = data.add_vars([(('__NODE__', nid), tid)])
					yield rewrite.Node(TypedName(tree.kind, nid), ()), data
	elif isinstance(tree, rewrite.List):
		for childinfos in itertools.product(*[infer_types(c) for c in tree.children]):
			childs,wildss = zip(*childinfos)
			data = functools.reduce(WildCards.merge, (x.rename_vars([('__TOP__', ('__TOP__', i))]) for i,x in enumerate(wildss)), initial = WildCards({}, {}))
			if data is not None:
				data,(tid,) = data.add_types([WTypeList(tuple(data.vars[('__TOP__', i)] for i in range(len(wildss))))])
				data = data.add_vars([('__TOP__', tid)])
				data = data.del_vars([('__TOP__', i) for i in range(len(wildss))])
				yield rewrite.List(childs), data
	else:
		assert False

def deref_types(tree, data):
	if isinstance(tree, rewrite.Node):
		t = data.get_var(('__NODE__', tree.kind.type))
		tree = tree._replace(kind = tree.kind._replace(type = t))
	return tree.map(lambda tree: deref_types(tree, data))

if __name__ == '__main__':
	tree = rewrite.parse_tree("@ ([3 x] [y 4])")

	print(tree)
	print()
	for tree,data in infer_types(tree):
		print(tree)
		print()
		print(data)
		print()
		print(deref_types(tree, data))
		print()