/*!
 * qLite 1.3.2
 * 선택자와 이벤트와 Ajax만 담은 작은 라이브러리
 */
(function (win, doc) {

	function QLite(nodes) {
		for (var i = 0; i < nodes.length; i++) {
			this[i] = nodes[i];
		}
		this.length = nodes.length;
	}

	var $ = function (sel, ctx) {
		if (typeof sel === "function") {
			if (doc.readyState !== "loading") {
				sel();
			} else {
				doc.addEventListener("DOMContentLoaded", sel);
			}
			return;
		}
		if (sel instanceof QLite) {
			return sel;
		}
		if (typeof sel === "string") {
			return new QLite((ctx ? $(ctx)[0] : doc).querySelectorAll(sel));
		}
		return new QLite(sel ? [sel] : []);
	};

	$.fn = QLite.prototype = {

		each: function (fn) {
			for (var i = 0; i < this.length; i++) {
				fn.call(this[i], i, this[i]);
			}
			return this;
		},

		find: function (sel) {
			return $(sel, this[0]);
		},

		closest: function (sel) {
			return $(this[0] && this[0].closest(sel));
		},

		on: function (types, fn) {
			return this.each(function () {
				var node = this;
				$.each(types.split(" "), function (i, type) {
					node.addEventListener(type, function (e) {
						if (fn.call(node, e) === false) {
							e.preventDefault();
						}
					});
				});
			});
		},

		val: function (value) {
			if (value === undefined) {
				return this[0] ? this[0].value : "";
			}
			return this.each(function () { this.value = value; });
		},

		html: function (value) {
			if (value === undefined) {
				return this[0] ? this[0].innerHTML : "";
			}
			return this.each(function () { this.innerHTML = value; });
		},

		text: function (value) {
			if (value === undefined) {
				return this[0] ? this[0].textContent : "";
			}
			return this.each(function () { this.textContent = value; });
		},

		attr: function (name, value) {
			if (value === undefined) {
				return this[0] ? this[0].getAttribute(name) : null;
			}
			return this.each(function () { this.setAttribute(name, value); });
		},

		prop: function (name, value) {
			if (value === undefined) {
				return this[0] ? this[0][name] : undefined;
			}
			return this.each(function () { this[name] = value; });
		},

		addClass: function (name) {
			return this.each(function () { this.classList.add(name); });
		},

		removeClass: function (name) {
			return this.each(function () { this.classList.remove(name); });
		},

		toggleClass: function (name, on) {
			return this.each(function () { this.classList.toggle(name, on); });
		},

		hasClass: function (name) {
			return !!this[0] && this[0].classList.contains(name);
		},

		show: function () {
			return this.each(function () { this.hidden = false; });
		},

		hide: function () {
			return this.each(function () { this.hidden = true; });
		},

		focus: function () {
			if (this[0]) {
				this[0].focus();
			}
			return this;
		},

		/* 이름이 있는 입력값을 a=1&b=2 모양으로 모은다 */
		serialize: function () {
			var pairs = {};
			$.each(this[0].elements, function (i, el) {
				var off = (el.type === "checkbox" || el.type === "radio") && !el.checked;
				if (el.name && !el.disabled && !off && el.type !== "button" && el.type !== "submit") {
					pairs[el.name] = el.value;
				}
			});
			return $.param(pairs);
		}
	};

	$.each = function (list, fn) {
		for (var i = 0; i < list.length; i++) {
			fn.call(list[i], i, list[i]);
		}
	};

	$.trim = function (text) {
		return (text || "").replace(/^\s+|\s+$/g, "");
	};

	$.param = function (data) {
		var pairs = [];
		for (var name in data) {
			pairs.push(encodeURIComponent(name) + "=" + encodeURIComponent(data[name]));
		}
		return pairs.join("&").replace(/%20/g, "+");
	};

	$.ajax = function (opt) {
		var xhr = new XMLHttpRequest();
		var data = typeof opt.data === "string" ? opt.data : $.param(opt.data || {});
		xhr.open(opt.type || "POST", opt.url, true);
		xhr.setRequestHeader("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
		xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
		xhr.onreadystatechange = function () {
			if (xhr.readyState !== 4) {
				return;
			}
			if (xhr.status === 200) {
				opt.success(opt.dataType === "html" ? xhr.responseText : JSON.parse(xhr.responseText));
			} else if (opt.error) {
				opt.error(xhr);
			}
			if (opt.complete) {
				opt.complete();
			}
		};
		xhr.send(data);
	};

	win.$ = win.qLite = $;

})(window, document);
